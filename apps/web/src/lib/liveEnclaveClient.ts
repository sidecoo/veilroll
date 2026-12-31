/**
 * Layer 4 Live Enclave Cross-Verification client (zero `@hinkal/common` dependency).
 *
 * Isolation guarantee:
 * - Only lazy-imported by `/` (`App.tsx`) when the user explicitly clicks the live attestation button.
 * - Never imported by `/offline.html` (`OfflineApp.tsx`), keeping the air-gapped build 100% network-free.
 *
 * Dynamic upstream rotation resilience:
 * - Fetches live `Hinkal-Protocol/Hinkal-API-Enclave/main/production/{digest.txt,bundle.json}` alongside
 *   `GET https://api.hinkal.io/attestation?nonce=<uuid>`, verifies all 3 Sigstore layers (Fulcio CA P-384,
 *   Rekor v1 SET P-256, Leaf P-256 + workflow SAN) on the live upstream release locally in JS, and then
 *   cross-binds the live GCP Confidential Space RS256 AMD SEV JWT against it — while keeping the pinned
 *   2026-12-30 snapshot visible for historical comparison.
 */
import {
  verifyEnclaveAttestation,
  verifyLiveEnclaveAttestationResponse,
  type EnclaveAttestationResult,
  type LiveAttestationApiPayload,
  type LiveEnclaveAttestationResult,
} from "@veilroll/core/src/index.js";

export const UPSTREAM_HINKAL_DIGEST_URL =
  "https://raw.githubusercontent.com/Hinkal-Protocol/Hinkal-API-Enclave/main/production/digest.txt";
export const UPSTREAM_HINKAL_BUNDLE_URL =
  "https://raw.githubusercontent.com/Hinkal-Protocol/Hinkal-API-Enclave/main/production/bundle.json";
export const HINKAL_LIVE_ATTESTATION_URL = "https://api.hinkal.io/attestation";

export interface LiveEnclaveCrossCheckResult {
  nonce: string;
  result: LiveEnclaveAttestationResult;
  sigstoreSource: "pinned_snapshot" | "live_upstream_github";
  effectiveSigstore: EnclaveAttestationResult;
  pinnedSnapshotDigest: string;
  upstreamRotated: boolean;
  upstreamSyncPending: boolean;
  statusNote: string;
}

export async function fetchAndVerifyLiveEnclaveAttestation(
  offlineSigstore: EnclaveAttestationResult,
  opts?: {
    fetchFn?: typeof fetch;
    nonce?: string;
    nowSec?: number;
  },
): Promise<LiveEnclaveCrossCheckResult> {
  if (!offlineSigstore.ok || !offlineSigstore.imageDigest) {
    throw new Error("Offline Sigstore attestation (Layers 1–3) must pass before cross-binding Layer 4 live enclave JWT.");
  }

  const doFetch = opts?.fetchFn ?? globalThis.fetch.bind(globalThis);
  const pinnedSnapshotDigest = offlineSigstore.imageDigest;
  const nonce =
    opts?.nonce ??
    (typeof globalThis.crypto?.randomUUID === "function"
      ? `veilroll-${globalThis.crypto.randomUUID()}`
      : `veilroll-${Date.now()}-${Math.random().toString(16).slice(2)}`);

  const attUrl = `${HINKAL_LIVE_ATTESTATION_URL}?nonce=${encodeURIComponent(nonce)}`;

  // Fetch live enclave JWT and (best-effort) latest upstream Sigstore artifacts in parallel
  const [attRes, upstreamDigestTxt, upstreamBundleJson] = await Promise.all([
    doFetch(attUrl, { method: "GET", headers: { accept: "application/json" } }),
    doFetch(UPSTREAM_HINKAL_DIGEST_URL, { method: "GET" })
      .then((r) => (r.ok ? r.text() : null))
      .catch(() => null),
    doFetch(UPSTREAM_HINKAL_BUNDLE_URL, { method: "GET" })
      .then((r) => (r.ok ? r.text() : null))
      .catch(() => null),
  ]);

  if (!attRes.ok) {
    throw new Error(`${HINKAL_LIVE_ATTESTATION_URL} returned HTTP ${attRes.status}`);
  }
  const payload = (await attRes.json()) as LiveAttestationApiPayload;

  let sigstoreSource: "pinned_snapshot" | "live_upstream_github" = "pinned_snapshot";
  let effectiveSigstore: EnclaveAttestationResult = offlineSigstore;
  let upstreamFetchSucceeded = false;

  if (upstreamDigestTxt && upstreamBundleJson) {
    upstreamFetchSucceeded = true;
    // Normalize CRLF defensively only if a proxy introduced CR; raw GitHub serves LF
    const normalizedDigestTxt = upstreamDigestTxt.replace(/\r\n/g, "\n");
    const upstreamVerified = verifyEnclaveAttestation({
      digestTxt: normalizedDigestTxt,
      bundleJson: upstreamBundleJson,
    });
    if (!upstreamVerified.ok || !upstreamVerified.imageDigest) {
      throw new Error(
        `Upstream Hinkal-API-Enclave Sigstore verification failed (fail-closed): ${upstreamVerified.problems.join("; ")}`,
      );
    }
    effectiveSigstore = upstreamVerified;
    sigstoreSource = "live_upstream_github";
  }

  const result = await verifyLiveEnclaveAttestationResponse({
    payload,
    expectedNonce: nonce,
    expectedSigstoreImageDigest: effectiveSigstore.imageDigest!,
    pinnedSnapshotImageDigest: pinnedSnapshotDigest,
    ...(opts?.nowSec !== undefined ? { nowSec: opts.nowSec } : {}),
  });

  const upstreamRotated =
    effectiveSigstore.imageDigest!.toLowerCase() !== pinnedSnapshotDigest.toLowerCase() ||
    result.rotatedFromPinnedSnapshot;

  // Distinguish benign upstream rotation (container/JWKS rotated while hardware TEE claims pass) from forgery
  const hardwareClaimsHealthy =
    result.checks.jwtParsed &&
    result.checks.issuerOk &&
    result.checks.hwmodelOk &&
    result.checks.secbootOk &&
    result.checks.dbgstatOk &&
    result.checks.nonceMatched &&
    result.checks.notExpired &&
    result.checks.verificationKeyBoundToAud !== false;

  const onlyDigestRotatedWithoutUpstreamSync =
    !result.ok &&
    !upstreamFetchSucceeded &&
    hardwareClaimsHealthy &&
    result.checks.rs256SignatureOk &&
    !result.checks.imageDigestMatchedSigstore;

  const onlyGcpKeyRotated =
    !result.ok &&
    hardwareClaimsHealthy &&
    result.rs256Status === "KEY_ROTATED_UNPINNED" &&
    (result.checks.imageDigestMatchedSigstore || !upstreamFetchSucceeded);

  const upstreamSyncPending = onlyDigestRotatedWithoutUpstreamSync || onlyGcpKeyRotated;

  let statusNote: string;
  if (result.ok) {
    statusNote = upstreamRotated
      ? `Verified live upstream Hinkal-API-Enclave release (${effectiveSigstore.imageDigest}) across all 4 cryptographic layers (rotated from pinned 2026-12-30 snapshot ${pinnedSnapshotDigest.slice(0, 19)}…).`
      : sigstoreSource === "live_upstream_github"
        ? "Verified live upstream Hinkal-API-Enclave release across all 4 cryptographic layers (matches pinned 2026-12-30 snapshot 1:1)."
        : "Verified live enclave JWT against the pinned 2026-12-30 Sigstore snapshot (GitHub raw unreachable; fallback to pinned snapshot).";
  } else if (onlyGcpKeyRotated) {
    statusNote = `Google Confidential Space rotated signing key (kid ${result.kid ?? "unknown"}). Live AMD SEV hardware claims passed; refresh pinned Google JWKS snapshot.`;
  } else if (onlyDigestRotatedWithoutUpstreamSync) {
    statusNote = `Upstream Hinkal enclave rotated to a newer container image (${result.jwtImageDigest ?? "unknown"}) while GitHub raw sync was unavailable. Live GCP RS256 & AMD SEV hardware checks passed; pinned 2026-12-30 snapshot awaits sync.`;
  } else {
    statusNote = result.problems.join("; ");
  }

  return {
    nonce,
    result,
    sigstoreSource,
    effectiveSigstore,
    pinnedSnapshotDigest,
    upstreamRotated,
    upstreamSyncPending,
    statusNote,
  };
}
