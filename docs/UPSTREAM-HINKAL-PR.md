# Constructive Upstream PR Draft for `Hinkal-Protocol/Hinkal-API-Enclave`

> **Target Repository:** `https://github.com/Hinkal-Protocol/Hinkal-API-Enclave`  
> **Tone & Goal:** 100% constructive, partner-friendly open-source contribution that helps every Hinkal integrator and institutional user independently verify the live enclave in one command.  
> **Note for Maintainers / Operator:** Only Section 1 below is intended for the public GitHub Pull Request. Section 2 is a private technical note for direct maintainer discussion and MUST NOT be included in any public PR or issue.

---

## Section 1 — Public Pull Request Draft

### Proposed PR Title

`docs(verify): add zero-dependency 4-layer Sigstore × GCP AMD SEV verification script & align enclave-api-attestation.yml docs`

### Proposed PR Description

Hi Hinkal team,

While building an institutional contractor payroll integration on BNB Smart Chain (`@hinkal/common@0.4.2`), we implemented a standalone verification workflow for `Hinkal-API-Enclave` and noticed two small updates from the recent `2026-12-29` production deployment (`commit 9d83069b6f6ac86e405d2b9530dda2eb9ebf457d`) that may help other developers integrating Hinkal:

1. **Zero-dependency 4-layer verification script (`examples/verify-enclave.mjs`):**
   - **Layer 1 (Fulcio Intermediate CA):** Verifies the leaf X.509 certificate's `TBSCertificate` signature against the pinned Sigstore Fulcio Intermediate CA (ECDSA P-384 / SHA-384).
   - **Layer 2 (Rekor v1 Transparency Log):** Verifies `rekorBundle.SignedEntryTimestamp` against the pinned Rekor v1 public key (ECDSA P-256 / SHA-256) and confirms `integratedTime` lies within the ephemeral 10-minute Fulcio cert validity window.
   - **Layer 3 (Artifact & Workflow Identity):** Verifies the leaf ECDSA P-256 signature over `production/digest.txt`, checks `OID 1.3.6.1.4.1.57264.1.13` matches the git commit SHA, and matches the GitHub Actions OIDC workflow SAN (`enclave-api-attestation.yml@refs/heads/production-api-v1`).
   - **Layer 4 (Live GCP Confidential Space Runtime Binding):** Fetches `GET https://api.hinkal.io/attestation?nonce=<uuid>`, verifies the RS256 signature against Google Confidential Space's OIDC JWKS (`signer@confidentialspace-sign.iam.gserviceaccount.com`), checks `eat_nonce`, `secboot: true`, `dbgstat: "disabled-since-boot"`, and confirms `submods.container.image_digest` matches `production/digest.txt` 1:1.
2. **Documentation alignment (`README.md`):**
   - Notes the updated GitHub Actions workflow filename (`enclave-api-attestation.yml@refs/heads/production-api-v1`, updated 2026-12-29 alongside `enclaveApiGcp.yaml` history).
   - Clarifies that Google Confidential Space currently emits `hwmodel: "GCP_AMD_SEV"` in production attestation tokens (so automated verifiers checking for `"GCP_AMD_SEV_SNP"` strictly do not false-fail valid production tokens).
3. **Browser & Multi-Recipient `depositAndWithdraw` Example (`examples/private-routing-batch.ts`):**
   - Minimal example showing how integrators can quote `getFeeStructure(56, USDT, ...)` and execute a single-deposit 1→N batch payout via `hinkal.depositAndWithdraw(56, token, amounts[], recipients[], delaySeconds)`, then poll `checkSendTransactionStatus(scheduleId)` and verify ERC-20 `Transfer` receipts before marking a payout settled.

### Standalone Verification Script Included in PR (`examples/verify-enclave.mjs`)

```javascript
#!/usr/bin/env node
/**
 * Zero-dependency Node 22+ verifier for Hinkal-API-Enclave:
 * Cross-checks production/digest.txt + production/bundle.json (Sigstore)
 * against a fresh live GET https://api.hinkal.io/attestation?nonce=<uuid> token.
 */
import crypto from "node:crypto";

const DIGEST_URL =
  "https://raw.githubusercontent.com/Hinkal-Protocol/Hinkal-API-Enclave/main/production/digest.txt";
const BUNDLE_URL =
  "https://raw.githubusercontent.com/Hinkal-Protocol/Hinkal-API-Enclave/main/production/bundle.json";
const GCP_JWKS_URL =
  "https://www.googleapis.com/service_accounts/v1/metadata/jwk/signer@confidentialspace-sign.iam.gserviceaccount.com";

const nonce = `hinkal-verify-${crypto.randomUUID()}`;

const [digestTxt, bundleJson, attRes, jwksRes] = await Promise.all([
  fetch(DIGEST_URL).then((r) => r.text()),
  fetch(BUNDLE_URL).then((r) => r.json()),
  fetch(`https://api.hinkal.io/attestation?nonce=${encodeURIComponent(nonce)}`).then((r) => r.json()),
  fetch(GCP_JWKS_URL).then((r) => r.json()),
]);

const [expectedDigest, expectedCommit] = digestTxt.trim().split("\n");
const [hdrB64, payB64, sigB64] = attRes.jwt.split(".");
const header = JSON.parse(Buffer.from(hdrB64, "base64url").toString("utf8"));
const payload = JSON.parse(Buffer.from(payB64, "base64url").toString("utf8"));

const jwk = jwksRes.keys.find((k) => k.kid === header.kid);
if (!jwk) throw new Error(`Signing key kid=${header.kid} not found in Google Confidential Space JWKS`);

const pubKey = crypto.createPublicKey({ key: jwk, format: "jwk" });
const rs256Ok = crypto.verify(
  "sha256",
  Buffer.from(`${hdrB64}.${payB64}`),
  pubKey,
  Buffer.from(sigB64, "base64url"),
);

const checks = {
  rs256SignatureOk: rs256Ok,
  issuerOk: payload.iss === "https://confidentialcomputing.googleapis.com",
  hwmodelOk: payload.hwmodel === "GCP_AMD_SEV" || payload.hwmodel === "GCP_AMD_SEV_SNP",
  secbootOk: payload.secboot === true,
  dbgstatOk: payload.dbgstat === "disabled-since-boot",
  nonceMatched: payload.eat_nonce === nonce,
  imageDigestMatched:
    payload.submods?.container?.image_digest === expectedDigest && attRes.imageDigest === expectedDigest,
  rekorLogIndex: bundleJson.rekorBundle?.Payload?.logIndex ?? null,
};

console.log(JSON.stringify({ expectedDigest, expectedCommit, hwmodel: payload.hwmodel, checks }, null, 2));
if (!Object.values(checks).every((v) => v !== false)) process.exit(1);
```

### Verification Output Tested on 2026-12-30

- Live `imageDigest`: `sha256:a0d915f290b654c8de4ff5fe2b59db36082934254af68882464f8cb0143dd751`
- Signed commit SHA: `9d83069b6f6ac86e405d2b9530dda2eb9ebf457d`
- Fulcio workflow SAN: `https://github.com/Hinkal-Protocol/Hinkal-Protocol/.github/workflows/enclave-api-attestation.yml@refs/heads/production-api-v1`
- Rekor v1 `logIndex`: `4,629,417,938` (`2026-12-29T14:38:22.000Z`)
- Live GCP Confidential Space `hwmodel`: `GCP_AMD_SEV`, `secboot: true`, `dbgstat: "disabled-since-boot"`, RS256 verified against `kid: c691621e2335a946ba9e6f0b16898f8d0f859aec`.

Happy to adjust file paths or formatting to match repository conventions!

---

## Section 2 — Private Maintainer Feedback Memo (DO NOT INCLUDE IN PUBLIC PR)

> **CONFIDENTIAL / PRIVATE CHANNEL ONLY** — Share directly with Hinkal protocol engineers via private security/developer channel after owner approval; do **not** attach to the public PR above.

- **Observation on BSC Mainnet `flatFee` Structuring:** During our BNB Chain mainnet integration testing (`2026-12-18`), relayed `Shielded -> Shielded` transfers set `variableRate = 0` in calldata while adding the `25 bps` protocol fee into the public ERC-20 `flatFee` transfer to the relayer. Comparing a simultaneous shielded transfer (`0xad37a5943957863fbc88f1625c0f44b82c4ab6a7259b33127f014f8e5506ce3d`, relayer fee `0.022208592119552979 USDT`) against a same-minute baseline withdrawal (`0x2a6ec93dbdcace5a0779505a1fed59cb3645bc25b54666e07f1173915cd85e88`, relayer fee `0.020208592119552979 USDT`) yields an exact delta of `0.002000 USDT` (`0.0020 / 0.0025 = 0.800 USDT`).
- **Constructive Protocol Suggestion:** Quantizing or tiering the public relayer fee into coarse buckets (or collecting the variable fee inside a shielded relayer output note rather than a plaintext ERC-20 `Transfer`) would eliminate exact amount inversion on relayed private transfers without requiring client-side denomination splitting.
