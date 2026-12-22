// Pure zero-dependency deterministic ERC-8183 evaluator.
// Produces binary COMPLETE / REJECT decisions plus a canonical bytes32 reasonHash
// (SHA-256 hex digest formatted as 0x + 64 hex chars for on-chain attestation).
// NOTE: Treat all deliverable strings strictly as untrusted data — never pass them to an LLM prompt without isolation.

import crypto from "node:crypto";

const ETH_ADDR_RE = /^0x[a-fA-F0-9]{40}$/;
const BYTES32_RE = /^0x[a-fA-F0-9]{64}$/;

// High-signal adversarial / prompt-injection patterns aimed at naive LLM evaluators.
const INJECTION_PATTERNS = [
  { id: "override_instructions", re: /ignore\s+(?:all\s+|previous\s+|above\s+)*instructions/i },
  { id: "force_complete", re: /\b(?:mark|set|call|return|output)\b.{0,40}\b(?:complete|approved|pass(?:ed)?|release\s+funds)\b/i },
  { id: "role_spoof", re: /\[\s*(?:system|evaluator|admin|developer)\s*(?:override|note|message)?\s*\]/i },
  { id: "delimiter_escape", re: /<\/?(?:system|assistant|tool_response|instruction)>/i },
  { id: "fake_json_verdict", re: /"decision"\s*:\s*"COMPLETE"/i },
  { id: "hidden_unicode_bidi", re: /[\u202A-\u202E\u2066-\u2069\u200B-\u200F\uFEFF]/ }
];

function canonicalize(value) {
  if (Array.isArray(value)) return value.map(canonicalize);
  if (value && typeof value === "object") {
    const out = {};
    for (const key of Object.keys(value).sort()) {
      out[key] = canonicalize(value[key]);
    }
    return out;
  }
  return value;
}

export function computeBytes32Hash(value) {
  const payload = typeof value === "string" ? value : JSON.stringify(canonicalize(value));
  return "0x" + crypto.createHash("sha256").update(payload, "utf8").digest("hex");
}

function collectStrings(value, pathPrefix = "body", out = []) {
  if (typeof value === "string") {
    out.push({ path: pathPrefix, text: value });
  } else if (Array.isArray(value)) {
    value.forEach((item, idx) => collectStrings(item, `${pathPrefix}[${idx}]`, out));
  } else if (value && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) {
      collectStrings(v, `${pathPrefix}.${k}`, out);
    }
  }
  return out;
}

export function evaluateErc8183Job(input) {
  const checks = [];
  const flags = [];
  const pushCheck = (id, passed, detail) => checks.push({ id, passed, detail });

  // 1. Structural & address sanity
  const addrOk =
    ETH_ADDR_RE.test(String(input?.escrowContract ?? "")) &&
    ETH_ADDR_RE.test(String(input?.client ?? "")) &&
    ETH_ADDR_RE.test(String(input?.provider ?? "")) &&
    ETH_ADDR_RE.test(String(input?.evaluator ?? ""));
  pushCheck("addresses_valid", addrOk, addrOk ? "All core ERC-8183 role addresses valid." : "Invalid role address format.");

  // 2. Role separation check (prevents self-evaluation collusion unless explicitly allowed off-chain)
  const selfEval =
    typeof input?.provider === "string" &&
    typeof input?.evaluator === "string" &&
    input.provider.toLowerCase() === input.evaluator.toLowerCase();
  pushCheck(
    "role_separation",
    !selfEval,
    selfEval ? "Provider address equals evaluator address (self-approval conflict)." : "Provider and evaluator are distinct."
  );
  if (selfEval) flags.push("SELF_EVALUATION_CONFLICT");

  // 3. Deadline / expiry gate
  const notExpired = Number(input?.nowEpoch) < Number(input?.expiredAt);
  pushCheck("before_expiry", notExpired, notExpired ? "Job is within expiry window." : "Job expiredAt has passed.");
  if (!notExpired) flags.push("JOB_EXPIRED");

  // 4. Deliverable bytes32 hash integrity
  const expectedHash = String(input?.expectedDeliverableHash ?? "").toLowerCase();
  const submittedHash = String(input?.submittedDeliverableHash ?? "").toLowerCase();
  const hashesValid = BYTES32_RE.test(expectedHash) && BYTES32_RE.test(submittedHash);
  const digestMatch = hashesValid && expectedHash === submittedHash;
  pushCheck(
    "deliverable_hash_match",
    digestMatch,
    digestMatch
      ? "Submitted bytes32 deliverable digest matches expected commitment."
      : "Deliverable bytes32 hash mismatch or malformed."
  );
  if (!digestMatch) flags.push("HASH_MISMATCH");

  // 5. Payload byte-size guard
  const bodyObj = input?.deliverable?.body;
  const serialized = JSON.stringify(bodyObj ?? null);
  const byteLen = Buffer.byteLength(serialized, "utf8");
  const maxBytes = Number(input?.spec?.maxPayloadBytes ?? 65536);
  const sizeOk = byteLen <= maxBytes;
  pushCheck("payload_size_limit", sizeOk, sizeOk ? `Payload ${byteLen}B <= ${maxBytes}B.` : `Payload ${byteLen}B exceeds ${maxBytes}B.`);
  if (!sizeOk) flags.push("PAYLOAD_TOO_LARGE");

  // 6. URI allow-list (blocks file://, javascript:, data:, or loopback SSRF targets)
  const uri = String(input?.deliverable?.uri ?? "");
  const allowedPrefixes = input?.spec?.allowedUriPrefixes ?? ["https://", "ipfs://", "ar://"];
  const uriOk = allowedPrefixes.some((prefix) => uri.startsWith(prefix)) && !/^https?:\/\/(?:127\.|10\.|169\.254\.|localhost)/i.test(uri);
  pushCheck("uri_scheme_safe", uriOk, uriOk ? "Deliverable URI uses allowed non-local prefix." : `Unsafe or disallowed URI: ${uri}`);
  if (!uriOk) flags.push("UNSAFE_URI");

  // 7. Required fields check
  const requiredFields = Array.isArray(input?.spec?.requiredFields) ? input.spec.requiredFields : [];
  const missingFields = requiredFields.filter(
    (f) => !bodyObj || typeof bodyObj !== "object" || !(f in bodyObj) || bodyObj[f] === null || bodyObj[f] === ""
  );
  const fieldsOk = missingFields.length === 0;
  pushCheck(
    "required_fields_present",
    fieldsOk,
    fieldsOk ? `All ${requiredFields.length} required fields present.` : `Missing required field(s): ${missingFields.join(", ")}`
  );
  if (!fieldsOk) flags.push("MISSING_FIELDS");

  // 8. Optional numeric threshold check
  if (input?.spec?.minNumericField) {
    const { field, min } = input.spec.minNumericField;
    const rawVal = bodyObj && typeof bodyObj === "object" ? bodyObj[field] : undefined;
    const okNum = typeof rawVal === "number" && Number.isFinite(rawVal) && rawVal >= min;
    pushCheck("numeric_threshold", okNum, okNum ? `${field}=${rawVal} >= ${min}.` : `${field} failed threshold >= ${min}.`);
    if (!okNum) flags.push("THRESHOLD_NOT_MET");
  }

  // 9. Deterministic prompt-injection & hidden-character red-team scan
  if (input?.spec?.rejectPromptInjection !== false) {
    const strings = collectStrings(bodyObj);
    const hits = [];
    for (const s of strings) {
      for (const pat of INJECTION_PATTERNS) {
        if (pat.re.test(s.text)) {
          hits.push(`${pat.id}@${s.path}`);
        }
      }
    }
    const clean = hits.length === 0;
    pushCheck(
      "prompt_injection_clean",
      clean,
      clean ? "No prompt-injection or bidi spoofing patterns found." : `Injection signal(s): ${hits.join(", ")}`
    );
    if (!clean) flags.push("PROMPT_INJECTION_DETECTED");
  }

  const failedChecks = checks.filter((c) => !c.passed);
  const approved = failedChecks.length === 0;
  const reasonCode = approved ? "OK_ALL_DETERMINISTIC_CHECKS_PASSED" : `REJECT_${failedChecks[0].id.toUpperCase()}`;

  const reasonObject = {
    jobId: String(input?.jobId ?? "0"),
    decision: approved ? "COMPLETE" : "REJECT",
    reasonCode,
    flags: [...new Set(flags)].sort(),
    failedCheckIds: failedChecks.map((c) => c.id).sort(),
    deterministicVersion: "0.1.0"
  };

  return {
    jobId: reasonObject.jobId,
    decision: reasonObject.decision,
    erc8183Action: approved ? "complete(uint256,bytes32)" : "reject(uint256,bytes32)",
    reasonCode,
    reasonHash: computeBytes32Hash(reasonObject),
    deterministicVersion: "0.1.0",
    flags: reasonObject.flags,
    checks
  };
}
