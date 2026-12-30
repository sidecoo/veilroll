/**
 * Layer 4 Live Enclave Cross-Verification client (zero `@hinkal/common` dependency).
 *
 * Isolation guarantee:
 * - Only lazy-imported by `/` (`App.tsx`) when the user explicitly clicks the live attestation button.
 * - Never imported by `/offline.html` (`OfflineApp.tsx`), keeping the air-gapped build 100% network-free.
 */
import {
  verifyLiveEnclaveAttestationResponse,
  type EnclaveAttestationResult,
  type LiveAttestationApiPayload,
  type LiveEnclaveAttestationResult,
} from "@veilroll/core/src/index.js";

export async function fetchAndVerifyLiveEnclaveAttestation(
  offlineSigstore: EnclaveAttestationResult,
): Promise<{ nonce: string; result: LiveEnclaveAttestationResult }> {
  if (!offlineSigstore.ok || !offlineSigstore.imageDigest) {
    throw new Error("Offline Sigstore attestation (Layers 1–3) must pass before cross-binding Layer 4 live enclave JWT.");
  }
  const nonce =
    typeof globalThis.crypto?.randomUUID === "function"
      ? `veilroll-${globalThis.crypto.randomUUID()}`
      : `veilroll-${Date.now()}-${Math.random().toString(16).slice(2)}`;
  const url = `https://api.hinkal.io/attestation?nonce=${encodeURIComponent(nonce)}`;
  const res = await fetch(url, { method: "GET", headers: { accept: "application/json" } });
  if (!res.ok) {
    throw new Error(`https://api.hinkal.io/attestation returned HTTP ${res.status}`);
  }
  const payload = (await res.json()) as LiveAttestationApiPayload;
  const result = await verifyLiveEnclaveAttestationResponse({
    payload,
    expectedNonce: nonce,
    expectedSigstoreImageDigest: offlineSigstore.imageDigest,
  });
  return { nonce, result };
}
