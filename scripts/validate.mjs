import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { evaluateErc8183Job } from "../src/evaluator.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, "..");

const inputSchema = JSON.parse(fs.readFileSync(path.join(root, "schemas/evaluator-input.schema.json"), "utf8"));
const outputSchema = JSON.parse(fs.readFileSync(path.join(root, "schemas/evaluator-output.schema.json"), "utf8"));
const cases = JSON.parse(fs.readFileSync(path.join(root, "fixtures/cases.json"), "utf8"));

assert.equal(inputSchema.type, "object");
assert.equal(outputSchema.type, "object");
assert.ok(Array.isArray(cases) && cases.length >= 5, "Expected at least 5 red-team cases");

let passed = 0;
for (const tc of cases) {
  for (const key of inputSchema.required) {
    assert.ok(Object.hasOwn(tc.input, key), `[${tc.name}] missing input field: ${key}`);
  }

  const out1 = evaluateErc8183Job(tc.input);
  const out2 = evaluateErc8183Job(tc.input);

  // Strict determinism check: identical input MUST yield byte-identical output.
  assert.deepEqual(out1, out2, `[${tc.name}] non-deterministic evaluator output`);

  for (const key of outputSchema.required) {
    assert.ok(Object.hasOwn(out1, key), `[${tc.name}] missing output field: ${key}`);
  }
  assert.match(out1.reasonHash, /^0x[a-f0-9]{64}$/, `[${tc.name}] invalid bytes32 reasonHash`);
  assert.equal(out1.decision, tc.expectedDecision, `[${tc.name}] expected ${tc.expectedDecision}, got ${out1.decision}`);

  if (tc.expectedReasonCode) {
    assert.equal(out1.reasonCode, tc.expectedReasonCode, `[${tc.name}] unexpected reasonCode`);
  }
  if (tc.expectedFlag) {
    assert.ok(out1.flags.includes(tc.expectedFlag), `[${tc.name}] missing expected flag ${tc.expectedFlag}; got ${out1.flags.join(",")}`);
  }

  if (tc.name === "self_evaluation_and_expired_rejected") {
    assert.ok(out1.flags.includes("JOB_EXPIRED"), "missing JOB_EXPIRED");
    assert.ok(out1.flags.includes("UNSAFE_URI"), "missing UNSAFE_URI");
  }

  console.log(`PASS ${tc.name} -> ${out1.decision} (${out1.reasonCode}) ${out1.reasonHash.slice(0, 14)}...`);
  passed += 1;
}

console.log(`\nValidated ${passed}/${cases.length} ERC-8183 deterministic evaluator cases (0 dependencies).`);
