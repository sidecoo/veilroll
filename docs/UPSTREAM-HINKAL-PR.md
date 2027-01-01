# Upstream Contribution for `Hinkal-Protocol/Hinkal-API-Enclave`

> **Target Repository:** `https://github.com/Hinkal-Protocol/Hinkal-API-Enclave`  
> **Submitted Public Pull Request:** [`Hinkal-Protocol/Hinkal-API-Enclave#4`](https://github.com/Hinkal-Protocol/Hinkal-API-Enclave/pull/4) (`OPEN`)  
> **Submitted Upstream Issue:** [`Hinkal-Protocol/Hinkal-API-Enclave#5`](https://github.com/Hinkal-Protocol/Hinkal-API-Enclave/issues/5) (`OPEN` — `Validate txCompletionTime as Unix timestamp (seconds) in /private-send`)  
> **Tone & Goal:** Constructive open-source contributions that help Hinkal integrators and institutional auditors verify the live GCP Confidential Space enclave against Sigstore artifacts and avoid relative-vs-Unix `txCompletionTime` footguns.

---

## Submitted PR #4 — Zero-Dependency Live Enclave & Sigstore Verifier

- **PR URL:** `https://github.com/Hinkal-Protocol/Hinkal-API-Enclave/pull/4`
- **PR Title:** `docs(verify): add zero-dependency Node.js live enclave and Sigstore verifier`
- **Changed File:** `examples/verify-enclave.mjs` (1 file, +109 lines)

### What PR #4 Automates (`examples/verify-enclave.mjs`)

1. **Sigstore leaf artifact signature check:** Verifies the ECDSA leaf certificate signature (`production/bundle.json`) over LF-normalized `production/digest.txt` (works cleanly on Linux, macOS, and Windows checkouts).
2. **Live GCP Confidential Space RS256 verification:** Fetches a fresh attestation JWT from `https://api.hinkal.io/attestation?nonce=<uuid>` and verifies its RS256 signature against Google Confidential Space's live JWKS (`signer@confidentialspace-sign.iam.gserviceaccount.com`).
3. **Runtime claim & digest cross-binding:** Confirms `iss`, `hwmodel` (`GCP_AMD_SEV` or `GCP_AMD_SEV_SNP`), `secboot === true`, `dbgstat === "disabled-since-boot"`, `eat_nonce` equality, `verificationPublicKey` binding in `aud`, and 1:1 `imageDigest` equality with `production/digest.txt`.

> **Verification Scope Note:** The minimal 109-line example in PR #4 intentionally stays zero-dependency and checks the Sigstore leaf signature + live GCP RS256 JWT + `aud` binding; it does **not** verify the pinned Sigstore Fulcio Intermediate CA (P-384) chain or Rekor v1 `SignedEntryTimestamp` (P-256). Veilroll's full 4-layer offline + live verifier (including Fulcio CA P-384, Rekor v1 SET P-256, workflow SAN, and live GCP RS256) lives in [`packages/core/src/sigstore.ts`](../packages/core/src/sigstore.ts).

### Live Verification Output Tested on 2026-12-30

- Live `imageDigest`: `sha256:a0d915f290b654c8de4ff5fe2b59db36082934254af68882464f8cb0143dd751`
- Signed commit SHA: `9d83069b6f6ac86e405d2b9530dda2eb9ebf457d`
- Fulcio workflow SAN: `https://github.com/Hinkal-Protocol/Hinkal-Protocol/.github/workflows/enclave-api-attestation.yml@refs/heads/production-api-v1`
- Rekor v1 `logIndex`: `4,629,417,938` (`2026-12-29T14:38:22.000Z`)
- Live GCP Confidential Space `hwmodel`: `GCP_AMD_SEV`, `secboot: true`, `dbgstat: "disabled-since-boot"`, RS256 verified against `kid: c691621e2335a946ba9e6f0b16898f8d0f859aec`, `aud` bound to `verificationPublicKey` — all 9 checks returned `true` (exit code `0`).
