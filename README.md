# ERC-8183 Deterministic Evaluator Kit

> Zero-dependency deterministic evaluator schemas, prompt-injection red-team fixtures, and verification runner for **ERC-8183 (Agentic Commerce)** escrow integrations (`complete(uint256,bytes32)` / `reject(uint256,bytes32)`).

In ERC-8183, the **Evaluator** is the single settlement authority with no protocol-level appeal. Naive LLM-only evaluators are vulnerable to prompt injection, hidden Unicode spoofing, tampered artifact digests, self-approval conflicts, expired job calls, and unsafe URI fetches. This kit shows the minimal **deterministic pre-settlement gate** we deploy in front of (or in place of) model-based judges.

## What's Inside (Zero Dependencies, Pure Node.js >= 22)

| Path | Purpose |
| --- | --- |
| `schemas/evaluator-input.schema.json` | Strict JSON Schema (Draft 2020-12) for job state, role separation, expiry, `bytes32` commitment, and deliverable rules |
| `schemas/evaluator-output.schema.json` | Binary `COMPLETE` / `REJECT` decision contract mapped to ERC-8183 actions plus canonical SHA-256 `bytes32` `reasonHash` |
| `src/evaluator.mjs` | Deterministic 9-check evaluator (addresses, role separation, expiry, digest match, size guard, SSRF-safe URI allow-list, required fields, numeric threshold, prompt-injection & bidi scan) |
| `fixtures/cases.json` | 6 red-team and baseline fixtures (valid pass, instruction override, role-spoof + fake JSON verdict, hidden zero-width/bidi Unicode, hash mismatch, self-evaluation + expiry + SSRF URI) |
| `scripts/validate.mjs` | Zero-dependency runner checking schema conformance, determinism (byte-identical repeat runs), and expected flags |

## Quickstart

```bash
npm test
```

## Fixed-Scope Integration Service (For Protocol & Agent Marketplace Teams)

We integrate deterministic pre-settlement evaluators and adversarial test harnesses directly into your ERC-8183 escrow, hook, or MCP workflow:

- **Scope & Pricing:** **$1,500–$4,000 USD** fixed-scope integration (tier depends on custom domain rules, on-chain hook adapter, and adversarial fixture suite)
- **Delivery Window:** **48 hours – 5 days** from signed scope & repository access
- **Settlement:** **USDC multisig** (milestone-based release; no custodial key handling — we never ask for or touch deployer private keys)
- **Direct Contact:** [https://klintworthbowthorpe.xyz](https://klintworthbowthorpe.xyz) · `hello@klintworthbowthorpe.cv`

### Included Deliverables

1. Custom `evaluator-input` / `evaluator-output` schemas matched to your job types & `bytes32` `reasonHash` convention (optionally keccak256-aligned for Solidity on-chain verification).
2. Deterministic gate + prompt-injection red-team suite wired into your CI before funds release.
3. Optional adapter connecting evaluator output to your existing `complete` / `reject` signer queue or ERC-8004 reputation log.
4. Written threat-model checklist covering self-evaluation collusion, expiry races, SSRF URI fetches, and payload DoS.

## Security & Scope Notes

- Deliverable text is treated strictly as untrusted data — never interpolated into an LLM prompt.
- `computeBytes32Hash` uses canonical JSON + SHA-256 for zero-dependency portability; swap to `keccak256` if your on-chain verifier expects Solidity's hash function.
- Pattern-based injection detection is a **hardened baseline**, not a replacement for full schema-constrained execution or cryptographic proofs (zkTLS/TEE/re-execution).
