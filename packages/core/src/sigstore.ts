import { toUtf8Bytes } from "ethers";
import { parseSafeJson, sha256Hex } from "./util.js";

/**
 * Pure-TS, zero-network, zero-node:* offline Sigstore / cosign transparency verifier
 * targeting Hinkal's official `Hinkal-Protocol/Hinkal-API-Enclave` attestation format
 * (`production/digest.txt` + `production/bundle.json`) and Sigstore v0.3 DSSE bundles.
 *
 * Cryptographically verifies ALL THREE offline Sigstore layers in pure BigInt/JS:
 *  1. Leaf Artifact Signature: ECDSA P-256 (secp256r1 / SHA-256) over `digest.txt` (or DSSE PAE)
 *     against the leaf Fulcio X.509 certificate's public key.
 *  2. Fulcio Intermediate CA Signature: ECDSA P-384 (secp384r1 / SHA-384) over the raw DER
 *     TBSCertificate bytes against the pinned Sigstore Fulcio Intermediate CA public key
 *     (`O=sigstore.dev, CN=sigstore-intermediate`, valid 2022-04-13 to 2031-10-05) — defeating
 *     self-signed / forged X.509 certificate spoofing.
 *  3. Rekor v1 Transparency Log SET: ECDSA P-256 (secp256r1 / SHA-256) over canonical RFC 8785
 *     `{body, integratedTime, logID, logIndex}` against the pinned Sigstore Rekor v1 public key
 *     (`logID: c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d`) — defeating
 *     forged / placeholder SignedEntryTimestamps.
 */

export const SIGSTORE_PUBLIC_REKOR_V1_LOG_ID =
  "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d";
export const GITHUB_ACTIONS_OIDC_ISSUER = "https://token.actions.githubusercontent.com";
/** Exact Hinkal enclave production workflow URI + ref (updated 2026-12-29 to enclave-api-attestation.yml; rejects arbitrary branches/PRs). */
export const DEFAULT_HINKAL_WORKFLOW_PREFIX =
  "https://github.com/Hinkal-Protocol/Hinkal-Protocol/.github/workflows/enclave-api-attestation.yml@refs/heads/production-api-v1";
export const LEGACY_HINKAL_WORKFLOW_PREFIX =
  "https://github.com/Hinkal-Protocol/Hinkal-Protocol/.github/workflows/enclaveApiGcp.yaml@refs/heads/production-api-v1";
export const ALLOWED_HINKAL_PRODUCTION_WORKFLOWS: readonly string[] = [
  DEFAULT_HINKAL_WORKFLOW_PREFIX,
  LEGACY_HINKAL_WORKFLOW_PREFIX,
];
export const DEFAULT_HINKAL_SOURCE_REF = "refs/heads/production-api-v1";

/** Pinned Sigstore Rekor v1 public key (secp256r1 / P-256; SHA-256(SPKI) === SIGSTORE_PUBLIC_REKOR_V1_LOG_ID). */
export const PINNED_REKOR_V1_P256_PUBKEY: [bigint, bigint] = [
  0xd86d98fb6b5a6dd4d5e41706881231d1af5f005c2b9016e62d21ad92ce0bdea5n,
  0xfac98634cee7c19e10bc52bfe2cb9e468563fff40fdb6362e10b7d0cf7e458b7n,
];

/**
 * Pinned Sigstore Fulcio Intermediate CA public key (secp384r1 / P-384;
 * O=sigstore.dev, CN=sigstore-intermediate, SHA-256 fingerprint 15:D7:95:34:...08:7E:FE:47,
 * valid 2022-04-13 to 2031-10-05).
 */
export const PINNED_FULCIO_INTERMEDIATE_P384_PUBKEY: [bigint, bigint] = [
  0xf11552ff2b07f8d3afb836723c866d8a581417d3656ab62901df473f5bc1047d54e4257becb492eecd19887e2713b1efn,
  0xee9b52e8bbef47f49393bf7c2d580cccb949e077887c5ded1d269ec4b718a52012af5912d0dfd1801273ffd8d60a25e7n,
];

/**
 * Real official production snapshot captured from `Hinkal-Protocol/Hinkal-API-Enclave`
 * (`production/digest.txt` and `production/bundle.json`, deployed 2026-12-29T14:38:22Z / verified 2026-12-30).
 */
export const OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT = {
  sourceRepo: "https://github.com/Hinkal-Protocol/Hinkal-API-Enclave",
  capturedDate: "2026-12-30",
  digestTxt: "sha256:a0d915f290b654c8de4ff5fe2b59db36082934254af68882464f8cb0143dd751\n9d83069b6f6ac86e405d2b9530dda2eb9ebf457d\n",
  bundleJson: "{\"base64Signature\":\"MEYCIQCwvUEc0mGM6OG7bF0yJ/Pd7umovxOp8Tpa2oKpQ96Y/gIhAN7shEpBA3+j5F9rZOcC+K6Eo+RjN+hxCjqtzv8766AC\",\"cert\":\"LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUhzakNDQnptZ0F3SUJBZ0lVU3BlSUJuUE5mVmgrdGdaWjNlNjJsR3Fub2Znd0NnWUlLb1pJemowRUF3TXcKTnpFVk1CTUdBMVVFQ2hNTWMybG5jM1J2Y21VdVpHVjJNUjR3SEFZRFZRUURFeFZ6YVdkemRHOXlaUzFwYm5SbApjbTFsWkdsaGRHVXdIaGNOTWpZeE1qSTVNVFF6T0RJeFdoY05Nall4TWpJNU1UUTBPREl4V2pBQU1Ga3dFd1lICktvWkl6ajBDQVFZSUtvWkl6ajBEQVFjRFFnQUVLSm1GV1E3YzFUOW9pUXMyNlkzOVZPR0FNZHZZKzNCSE9Bc3kKTXI1NkE3eFcxTWJFZ21jeE1qSWVGSnR1RVBCaUFwTzVsckZpMmFoY0h0SlRpUlBsMDZPQ0JsZ3dnZ1pVTUE0RwpBMVVkRHdFQi93UUVBd0lIZ0RBVEJnTlZIU1VFRERBS0JnZ3JCZ0VGQlFjREF6QWZCZ05WSFNNRUdEQVdnQlRmCjArblBWaVFSbHZtbzJPa29WYUxHTGhoa1B6Q0JqQVlEVlIwUkFRSC9CSUdCTUgrR2ZXaDBkSEJ6T2k4dloybDAKYUhWaUxtTnZiUzlJYVc1cllXd3RVSEp2ZEc5amIyd3ZTR2x1YTJGc0xWQnliM1J2WTI5c0x5NW5hWFJvZFdJdgpkMjl5YTJac2IzZHpMMlZ1WTJ4aGRtVXRZWEJwTFdGMGRHVnpkR0YwYVc5dUxubHRiRUJ5WldaekwyaGxZV1J6CkwzQnliMlIxWTNScGIyNHRZWEJwTFhZeE1Ea0dDaXNHQVFRQmc3OHdBUUVFSzJoMGRIQnpPaTh2ZEc5clpXNHUKWVdOMGFXOXVjeTVuYVhSb2RXSjFjMlZ5WTI5dWRHVnVkQzVqYjIwd0VnWUtLd1lCQkFHRHZ6QUJBZ1FFY0hWegphREEyQmdvckJnRUVBWU8vTUFFREJDZzVaRGd6TURZNVlqWm1ObUZqT0RabE5EQTFaREppT1RVek1HUmtZVEpsCllqbGxZbVkwTlRka01DUUdDaXNHQVFRQmc3OHdBUVFFRmtSbGNHeHZlU0JGYm1Oc1lYWmxMVUZRU1NCSFExQXcKTFFZS0t3WUJCQUdEdnpBQkJRUWZTR2x1YTJGc0xWQnliM1J2WTI5c0wwaHBibXRoYkMxUWNtOTBiMk52YkRBcQpCZ29yQmdFRUFZTy9NQUVHQkJ4eVpXWnpMMmhsWVdSekwzQnliMlIxWTNScGIyNHRZWEJwTFhZeE1Ec0dDaXNHCkFRUUJnNzh3QVFnRUxRd3JhSFIwY0hNNkx5OTBiMnRsYmk1aFkzUnBiMjV6TG1kcGRHaDFZblZ6WlhKamIyNTAKWlc1MExtTnZiVENCalFZS0t3WUJCQUdEdnpBQkNRUi9ESDFvZEhSd2N6b3ZMMmRwZEdoMVlpNWpiMjB2U0dsdQphMkZzTFZCeWIzUnZZMjlzTDBocGJtdGhiQzFRY205MGIyTnZiQzh1WjJsMGFIVmlMM2R2Y210bWJHOTNjeTlsCmJtTnNZWFpsTFdGd2FTMWhkSFJsYzNSaGRHbHZiaTU1Yld4QWNtVm1jeTlvWldGa2N5OXdjbTlrZFdOMGFXOXUKTFdGd2FTMTJNVEE0QmdvckJnRUVBWU8vTUFFS0JDb01LRGxrT0RNd05qbGlObVkyWVdNNE5tVTBNRFZrTW1JNQpOVE13WkdSaE1tVmlPV1ZpWmpRMU4yUXdIUVlLS3dZQkJBR0R2ekFCQ3dRUERBMW5hWFJvZFdJdGFHOXpkR1ZrCk1FSUdDaXNHQVFRQmc3OHdBUXdFTkF3eWFIUjBjSE02THk5bmFYUm9kV0l1WTI5dEwwaHBibXRoYkMxUWNtOTAKYjJOdmJDOUlhVzVyWVd3dFVISnZkRzlqYjJ3d09BWUtLd1lCQkFHRHZ6QUJEUVFxRENnNVpEZ3pNRFk1WWpabQpObUZqT0RabE5EQTFaREppT1RVek1HUmtZVEpsWWpsbFltWTBOVGRrTUN3R0Npc0dBUVFCZzc4d0FRNEVIZ3djCmNtVm1jeTlvWldGa2N5OXdjbTlrZFdOMGFXOXVMV0Z3YVMxMk1UQVpCZ29yQmdFRUFZTy9NQUVQQkFzTUNUVTMKTVRVd05qWTFNakF5QmdvckJnRUVBWU8vTUFFUUJDUU1JbWgwZEhCek9pOHZaMmwwYUhWaUxtTnZiUzlJYVc1cgpZV3d0VUhKdmRHOWpiMnd3R1FZS0t3WUJCQUdEdnpBQkVRUUxEQWt4TURFeU1EWTFOamN3Z1lRR0Npc0dBUVFCCmc3OHdBUklFZGd4MGFIUjBjSE02THk5bmFYUm9kV0l1WTI5dEwwaHBibXRoYkMxUWNtOTBiMk52YkM5SWFXNXIKWVd3dFVISnZkRzlqYjJ3dkxtZHBkR2gxWWk5M2IzSnJabXh2ZDNNdlpXNWpiR0YyWlVGd2FVZGpjQzU1WVcxcwpRSEpsWm5NdmFHVmhaSE12Y0hKdlpIVmpkR2x2YmkxaGNHa3RkakV3T0FZS0t3WUJCQUdEdnpBQkV3UXFEQ2c1ClpEZ3pNRFk1WWpabU5tRmpPRFpsTkRBMVpESmlPVFV6TUdSa1lUSmxZamxsWW1ZME5UZGtNQlFHQ2lzR0FRUUIKZzc4d0FSUUVCZ3dFY0hWemFEQm1CZ29yQmdFRUFZTy9NQUVWQkZnTVZtaDBkSEJ6T2k4dloybDBhSFZpTG1OdgpiUzlJYVc1cllXd3RVSEp2ZEc5amIyd3ZTR2x1YTJGc0xWQnliM1J2WTI5c0wyRmpkR2x2Ym5NdmNuVnVjeTgxCk1qVTBNVGN6TXpBM05pOWhkSFJsYlhCMGN5OHhNQmNHQ2lzR0FRUUJnNzh3QVJZRUNRd0hjSEpwZG1GMFpUQlYKQmdvckJnRUVBWU8vTUFFWUJFY01SWEpsY0c4NlNHbHVhMkZzTFZCeWIzUnZZMjlzTDBocGJtdGhiQzFRY205MApiMk52YkRweVpXWTZjbVZtY3k5b1pXRmtjeTl3Y205a2RXTjBhVzl1TFdGd2FTMTJNVENCaVFZS0t3WUJCQUhXCmVRSUVBZ1I3QkhrQWR3QjFBTjA5TUdyR3h4RXlZeGtlSEpsbk53S2lTbDY0M2p5dC80ZUtjb0F2S2U2T0FBQUIKb3NJODZwZ0FBQVFEQUVZd1JBSWdiUTVoQW5zYjE1OEs4QWI4ME1vYjVDUW9uUWZHeW12YmRsK2JsZ2JyT2xjQwpJQkhjY3MwalZOVFdZWjJMR1YvNDNueHA2Rjg1bkNTN3llL0FaS0FDV3lTVk1Bb0dDQ3FHU000OUJBTURBMmNBCk1HUUNNSEZCOExVN21yN0NOaHIySzEvSUlRZTA3K29JMW9ndkV2WWh1ZlU2NXM0TytreHNpMFYrMXc4a292Y2gKTW9nUll3SXdNRlhwempRZVF0by8zQ0FLOWpESGxMMHZ5ZmZsVnhKUzllVFY3WFB3V25Xd2h5cU16RHpVdmFNWgpqc0Q2VFZQZgotLS0tLUVORCBDRVJUSUZJQ0FURS0tLS0tCg==\",\"rekorBundle\":{\"SignedEntryTimestamp\":\"MEUCIC9BHd9vZ0OqcSweFp2Kw04ZB2ArmB3N7mr5Ve92TbAJAiEAkOtsORlySeX3CCBJdu0yTUc/l9xcjzmBhwO2X58U41Y=\",\"Payload\":{\"body\":\"eyJhcGlWZXJzaW9uIjoiMC4wLjEiLCJraW5kIjoiaGFzaGVkcmVrb3JkIiwic3BlYyI6eyJkYXRhIjp7Imhhc2giOnsiYWxnb3JpdGhtIjoic2hhMjU2IiwidmFsdWUiOiJhNDI5ZmJlMTlhYWEyZWMwNTg4MWQxNzc3OWIyMjFhZjFmZGY3NzM5NGI0OGJlNjFiNmZkMTdhM2M5Y2NhYjQ3In19LCJzaWduYXR1cmUiOnsiY29udGVudCI6Ik1FWUNJUUN3dlVFYzBtR002T0c3YkYweUovUGQ3dW1vdnhPcDhUcGEyb0twUTk2WS9nSWhBTjdzaEVwQkEzK2o1RjlyWk9jQytLNkVvK1JqTitoeENqcXR6djg3NjZBQyIsInB1YmxpY0tleSI6eyJjb250ZW50IjoiTFMwdExTMUNSVWRKVGlCRFJWSlVTVVpKUTBGVVJTMHRMUzB0Q2sxSlNVaHpha05EUW5wdFowRjNTVUpCWjBsVlUzQmxTVUp1VUU1bVZtZ3JkR2RhV2pObE5qSnNSM0Z1YjJabmQwTm5XVWxMYjFwSmVtb3dSVUYzVFhjS1RucEZWazFDVFVkQk1WVkZRMmhOVFdNeWJHNWpNMUoyWTIxVmRWcEhWakpOVWpSM1NFRlpSRlpSVVVSRmVGWjZZVmRrZW1SSE9YbGFVekZ3WW01U2JBcGpiVEZzV2tkc2FHUkhWWGRJYUdOT1RXcFplRTFxU1RWTlZGRjZUMFJKZUZkb1kwNU5hbGw0VFdwSk5VMVVVVEJQUkVsNFYycEJRVTFHYTNkRmQxbElDa3R2V2tsNmFqQkRRVkZaU1V0dldrbDZhakJFUVZGalJGRm5RVVZMU20xR1YxRTNZekZVT1c5cFVYTXlObGt6T1ZaUFIwRk5aSFpaS3pOQ1NFOUJjM2tLVFhJMU5rRTNlRmN4VFdKRloyMWplRTFxU1dWR1NuUjFSVkJDYVVGd1R6VnNja1pwTW1Gb1kwaDBTbFJwVWxCc01EWlBRMEpzWjNkbloxcFZUVUUwUndwQk1WVmtSSGRGUWk5M1VVVkJkMGxJWjBSQlZFSm5UbFpJVTFWRlJFUkJTMEpuWjNKQ1owVkdRbEZqUkVGNlFXWkNaMDVXU0ZOTlJVZEVRVmRuUWxSbUNqQXJibEJXYVZGU2JIWnRiekpQYTI5V1lVeEhUR2hvYTFCNlEwSnFRVmxFVmxJd1VrRlJTQzlDU1VkQ1RVZ3JSMlpYYURCa1NFSjZUMms0ZGxveWJEQUtZVWhXYVV4dFRuWmlVemxKWVZjMWNsbFhkM1JWU0VwMlpFYzVhbUl5ZDNaVFIyeDFZVEpHYzB4V1FubGlNMUoyV1RJNWMweDVOVzVoV0ZKdlpGZEpkZ3BrTWpsNVlUSmFjMkl6WkhwTU1sWjFXVEo0YUdSdFZYUlpXRUp3VEZkR01HUkhWbnBrUjBZd1lWYzVkVXh1YkhSaVJVSjVXbGRhZWt3eWFHeFpWMUo2Q2t3elFubGlNbEl4V1ROU2NHSXlOSFJaV0VKd1RGaFplRTFFYTBkRGFYTkhRVkZSUW1jM09IZEJVVVZGU3pKb01HUklRbnBQYVRoMlpFYzVjbHBYTkhVS1dWZE9NR0ZYT1hWamVUVnVZVmhTYjJSWFNqRmpNbFo1V1RJNWRXUkhWblZrUXpWcVlqSXdkMFZuV1V0TGQxbENRa0ZIUkhaNlFVSkJaMUZGWTBoV2VncGhSRUV5UW1kdmNrSm5SVVZCV1U4dlRVRkZSRUpEWnpWYVJHZDZUVVJaTlZscVdtMU9iVVpxVDBSYWJFNUVRVEZhUkVwcFQxUlZlazFIVW10WlZFcHNDbGxxYkd4WmJWa3dUbFJrYTAxRFVVZERhWE5IUVZGUlFtYzNPSGRCVVZGRlJtdFNiR05IZUhabFUwSkdZbTFPYzFsWVdteE1WVVpSVTFOQ1NGRXhRWGNLVEZGWlMwdDNXVUpDUVVkRWRucEJRa0pSVVdaVFIyeDFZVEpHYzB4V1FubGlNMUoyV1RJNWMwd3dhSEJpYlhSb1lrTXhVV050T1RCaU1rNTJZa1JCY1FwQ1oyOXlRbWRGUlVGWlR5OU5RVVZIUWtKNGVWcFhXbnBNTW1oc1dWZFNla3d6UW5saU1sSXhXVE5TY0dJeU5IUlpXRUp3VEZoWmVFMUVjMGREYVhOSENrRlJVVUpuTnpoM1FWRm5SVXhSZDNKaFNGSXdZMGhOTmt4NU9UQmlNblJzWW1rMWFGa3pVbkJpTWpWNlRHMWtjR1JIYURGWmJsWjZXbGhLYW1JeU5UQUtXbGMxTUV4dFRuWmlWRU5DYWxGWlMwdDNXVUpDUVVkRWRucEJRa05SVWk5RVNERnZaRWhTZDJONmIzWk1NbVJ3WkVkb01WbHBOV3BpTWpCMlUwZHNkUXBoTWtaelRGWkNlV0l6VW5aWk1qbHpUREJvY0dKdGRHaGlRekZSWTIwNU1HSXlUblppUXpoMVdqSnNNR0ZJVm1sTU0yUjJZMjEwYldKSE9UTmplVGxzQ21KdFRuTlpXRnBzVEZkR2QyRlRNV2hrU0ZKc1l6TlNhR1JIYkhaaWFUVTFZbGQ0UVdOdFZtMWplVGx2V2xkR2EyTjVPWGRqYlRsclpGZE9NR0ZYT1hVS1RGZEdkMkZUTVRKTlZFRTBRbWR2Y2tKblJVVkJXVTh2VFVGRlMwSkRiMDFMUkd4clQwUk5kMDVxYkdsT2JWa3lXVmROTkU1dFZUQk5SRlpyVFcxSk5RcE9WRTEzV2tkU2FFMXRWbWxQVjFacFdtcFJNVTR5VVhkSVVWbExTM2RaUWtKQlIwUjJla0ZDUTNkUlVFUkJNVzVoV0ZKdlpGZEpkR0ZIT1hwa1IxWnJDazFGU1VkRGFYTkhRVkZSUW1jM09IZEJVWGRGVGtGM2VXRklVakJqU0UwMlRIazVibUZZVW05a1YwbDFXVEk1ZEV3d2FIQmliWFJvWWtNeFVXTnRPVEFLWWpKT2RtSkRPVWxoVnpWeVdWZDNkRlZJU25aa1J6bHFZakozZDA5QldVdExkMWxDUWtGSFJIWjZRVUpFVVZGeFJFTm5OVnBFWjNwTlJGazFXV3BhYlFwT2JVWnFUMFJhYkU1RVFURmFSRXBwVDFSVmVrMUhVbXRaVkVwc1dXcHNiRmx0V1RCT1ZHUnJUVU4zUjBOcGMwZEJVVkZDWnpjNGQwRlJORVZJWjNkakNtTnRWbTFqZVRsdldsZEdhMk41T1hkamJUbHJaRmRPTUdGWE9YVk1WMFozWVZNeE1rMVVRVnBDWjI5eVFtZEZSVUZaVHk5TlFVVlFRa0Z6VFVOVVZUTUtUVlJWZDA1cVdURk5ha0Y1UW1kdmNrSm5SVVZCV1U4dlRVRkZVVUpEVVUxSmJXZ3daRWhDZWs5cE9IWmFNbXd3WVVoV2FVeHRUblppVXpsSllWYzFjZ3BaVjNkMFZVaEtkbVJIT1dwaU1uZDNSMUZaUzB0M1dVSkNRVWRFZG5wQlFrVlJVVXhFUVd0NFRVUkZlVTFFV1RGT2FtTjNaMWxSUjBOcGMwZEJVVkZDQ21jM09IZEJVa2xGWkdkNE1HRklVakJqU0UwMlRIazVibUZZVW05a1YwbDFXVEk1ZEV3d2FIQmliWFJvWWtNeFVXTnRPVEJpTWs1MllrTTVTV0ZYTlhJS1dWZDNkRlZJU25aa1J6bHFZakozZGt4dFpIQmtSMmd4V1drNU0ySXpTbkphYlhoMlpETk5kbHBYTldwaVIwWXlXbFZHZDJGVlpHcGpRelUxV1ZjeGN3cFJTRXBzV201TmRtRkhWbWhhU0UxMlkwaEtkbHBJVm1wa1IyeDJZbWt4YUdOSGEzUmtha1YzVDBGWlMwdDNXVUpDUVVkRWRucEJRa1YzVVhGRVEyYzFDbHBFWjNwTlJGazFXV3BhYlU1dFJtcFBSRnBzVGtSQk1WcEVTbWxQVkZWNlRVZFNhMWxVU214WmFteHNXVzFaTUU1VVpHdE5RbEZIUTJselIwRlJVVUlLWnpjNGQwRlNVVVZDWjNkRlkwaFdlbUZFUW0xQ1oyOXlRbWRGUlVGWlR5OU5RVVZXUWtablRWWnRhREJrU0VKNlQyazRkbG95YkRCaFNGWnBURzFPZGdwaVV6bEpZVmMxY2xsWGQzUlZTRXAyWkVjNWFtSXlkM1pUUjJ4MVlUSkdjMHhXUW5saU0xSjJXVEk1YzB3eVJtcGtSMngyWW01TmRtTnVWblZqZVRneENrMXFWVEJOVkdONlRYcEJNMDVwT1doa1NGSnNZbGhDTUdONU9IaE5RbU5IUTJselIwRlJVVUpuTnpoM1FWSlpSVU5SZDBoalNFcHdaRzFHTUZwVVFsWUtRbWR2Y2tKblJVVkJXVTh2VFVGRldVSkZZMDFTV0Vwc1kwYzRObE5IYkhWaE1rWnpURlpDZVdJelVuWlpNamx6VERCb2NHSnRkR2hpUXpGUlkyMDVNQXBpTWs1MllrUndlVnBYV1RaamJWWnRZM2s1YjFwWFJtdGplVGwzWTIwNWEyUlhUakJoVnpsMVRGZEdkMkZUTVRKTlZFTkNhVkZaUzB0M1dVSkNRVWhYQ21WUlNVVkJaMUkzUWtoclFXUjNRakZCVGpBNVRVZHlSM2g0UlhsWmVHdGxTRXBzYms1M1MybFRiRFkwTTJwNWRDODBaVXRqYjBGMlMyVTJUMEZCUVVJS2IzTkpPRFp3WjBGQlFWRkVRVVZaZDFKQlNXZGlVVFZvUVc1ellqRTFPRXM0UVdJNE1FMXZZalZEVVc5dVVXWkhlVzEyWW1Sc0sySnNaMkp5VDJ4alF3cEpRa2hqWTNNd2FsWk9WRmRaV2pKTVIxWXZORE51ZUhBMlJqZzFia05UTjNsbEwwRmFTMEZEVjNsVFZrMUJiMGREUTNGSFUwMDBPVUpCVFVSQk1tTkJDazFIVVVOTlNFWkNPRXhWTjIxeU4wTk9hSEl5U3pFdlNVbFJaVEEzSzI5Sk1XOW5ka1YyV1doMVpsVTJOWE0wVHl0cmVITnBNRllyTVhjNGEyOTJZMmdLVFc5blVsbDNTWGROUmxod2VtcFJaVkYwYnk4elEwRkxPV3BFU0d4TU1IWjVabVpzVm5oS1V6bGxWRlkzV0ZCM1YyNVhkMmg1Y1UxNlJIcFZkbUZOV2dwcWMwUTJWRlpRWmdvdExTMHRMVVZPUkNCRFJWSlVTVVpKUTBGVVJTMHRMUzB0Q2c9PSJ9fX19\",\"integratedTime\":1798555102,\"logIndex\":4629417938,\"logID\":\"c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d\"}}}",
} as const;

// ---------------------------------------------------------------- Base64 (pure JS)

const B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_MAP = new Int16Array(128).fill(-1);
for (let i = 0; i < B64_ALPHABET.length; i++) B64_MAP[B64_ALPHABET.charCodeAt(i)] = i;

export function decodeBase64(raw: string): Uint8Array {
  const cleaned = raw.replace(/\s+/g, "");
  if (cleaned.length === 0 || cleaned.length % 4 !== 0) throw new Error("invalid base64 length");
  const pad = cleaned.endsWith("==") ? 2 : cleaned.endsWith("=") ? 1 : 0;
  const outLen = (cleaned.length / 4) * 3 - pad;
  const out = new Uint8Array(outLen);
  let oi = 0;
  for (let i = 0; i < cleaned.length; i += 4) {
    const c0 = cleaned.charCodeAt(i);
    const c1 = cleaned.charCodeAt(i + 1);
    const c2 = cleaned.charCodeAt(i + 2);
    const c3 = cleaned.charCodeAt(i + 3);
    const v0 = c0 < 128 ? B64_MAP[c0]! : -1;
    const v1 = c1 < 128 ? B64_MAP[c1]! : -1;
    const v2 = c2 === 61 ? 0 : c2 < 128 ? B64_MAP[c2]! : -1;
    const v3 = c3 === 61 ? 0 : c3 < 128 ? B64_MAP[c3]! : -1;
    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) throw new Error("invalid base64 character");
    const triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    if (oi < outLen) out[oi++] = (triple >>> 16) & 0xff;
    if (oi < outLen) out[oi++] = (triple >>> 8) & 0xff;
    if (oi < outLen) out[oi++] = triple & 0xff;
  }
  return out;
}

function bytesToUtf8(bytes: Uint8Array): string {
  return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
}

// ---------------------------------------------------------------- Pure-BigInt Short-Weierstrass ECDSA (P-256 & P-384)

interface CurveParams {
  p: bigint;
  a: bigint;
  b: bigint;
  n: bigint;
  gx: bigint;
  gy: bigint;
}

const CURVE_P256: CurveParams = {
  p: 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn,
  a: 0xffffffff00000001000000000000000000000000fffffffffffffffffffffffcn,
  b: 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn,
  n: 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n,
  gx: 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n,
  gy: 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n,
};

const CURVE_P384: CurveParams = {
  p: 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffffn,
  a: 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffcn,
  b: 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aefn,
  n: 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n,
  gx: 0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7n,
  gy: 0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5fn,
};

type EcPoint = [bigint, bigint] | null;

function mod(a: bigint, m: bigint): bigint {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modInv(a: bigint, m: bigint): bigint {
  let t = 0n;
  let newT = 1n;
  let r = m;
  let newR = mod(a, m);
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  if (r !== 1n) throw new Error("scalar not invertible");
  return t < 0n ? t + m : t;
}

function isOnCurve(c: CurveParams, pt: [bigint, bigint]): boolean {
  const [x, y] = pt;
  if (x < 0n || x >= c.p || y < 0n || y >= c.p) return false;
  const lhs = mod(y * y, c.p);
  const rhs = mod(mod(x * x, c.p) * x + c.a * x + c.b, c.p);
  return lhs === rhs;
}

function ecAdd(c: CurveParams, p1: EcPoint, p2: EcPoint): EcPoint {
  if (!p1) return p2;
  if (!p2) return p1;
  const [x1, y1] = p1;
  const [x2, y2] = p2;
  if (x1 === x2) {
    if (mod(y1 + y2, c.p) === 0n) return null;
    const lam = mod((3n * x1 * x1 + c.a) * modInv(2n * y1, c.p), c.p);
    const x3 = mod(lam * lam - 2n * x1, c.p);
    const y3 = mod(lam * (x1 - x3) - y1, c.p);
    return [x3, y3];
  }
  const lam = mod((y2 - y1) * modInv(x2 - x1, c.p), c.p);
  const x3 = mod(lam * lam - x1 - x2, c.p);
  const y3 = mod(lam * (x1 - x3) - y1, c.p);
  return [x3, y3];
}

function ecMul(c: CurveParams, k: bigint, pt: EcPoint): EcPoint {
  let acc: EcPoint = null;
  let addend: EcPoint = pt;
  let n = mod(k, c.n);
  while (n > 0n) {
    if ((n & 1n) === 1n) acc = ecAdd(c, acc, addend);
    addend = ecAdd(c, addend, addend);
    n >>= 1n;
  }
  return acc;
}

function bytesToBigInt(bytes: Uint8Array): bigint {
  let acc = 0n;
  for (let i = 0; i < bytes.length; i++) acc = (acc << 8n) | BigInt(bytes[i]!);
  return acc;
}

// ---------------------------------------------------------------- Pure-JS FIPS 180-4 SHA-256 & SHA-384 (over raw bytes)

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function sha256BytesHex(bytes: Uint8Array): string {
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);
  const rotr = (x: number, n: number) => (x >>> n) | (x << (32 - n));

  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15]!, 7) ^ rotr(w[i - 15]!, 18) ^ (w[i - 15]! >>> 3);
      const s1 = rotr(w[i - 2]!, 17) ^ rotr(w[i - 2]!, 19) ^ (w[i - 2]! >>> 10);
      w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i]! + w[i]!) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + temp1) >>> 0;
      d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  return [h0, h1, h2, h3, h4, h5, h6, h7].map((x) => x.toString(16).padStart(8, "0")).join("");
}

const MASK64 = 0xffffffffffffffffn;
const SHA512_K: readonly bigint[] = [
  0x428a2f98d728ae22n, 0x7137449123ef65cdn, 0xb5c0fbcfec4d3b2fn, 0xe9b5dba58189dbbcn,
  0x3956c25bf348b538n, 0x59f111f1b605d019n, 0x923f82a4af194f9bn, 0xab1c5ed5da6d8118n,
  0xd807aa98a3030242n, 0x12835b0145706fben, 0x243185be4ee4b28cn, 0x550c7dc3d5ffb4e2n,
  0x72be5d74f27b896fn, 0x80deb1fe3b1696b1n, 0x9bdc06a725c71235n, 0xc19bf174cf692694n,
  0xe49b69c19ef14ad2n, 0xefbe4786384f25e3n, 0x0fc19dc68b8cd5b5n, 0x240ca1cc77ac9c65n,
  0x2de92c6f592b0275n, 0x4a7484aa6ea6e483n, 0x5cb0a9dcbd41fbd4n, 0x76f988da831153b5n,
  0x983e5152ee66dfabn, 0xa831c66d2db43210n, 0xb00327c898fb213fn, 0xbf597fc7beef0ee4n,
  0xc6e00bf33da88fc2n, 0xd5a79147930aa725n, 0x06ca6351e003826fn, 0x142929670a0e6e70n,
  0x27b70a8546d22ffcn, 0x2e1b21385c26c926n, 0x4d2c6dfc5ac42aedn, 0x53380d139d95b3dfn,
  0x650a73548baf63den, 0x766a0abb3c77b2a8n, 0x81c2c92e47edaee6n, 0x92722c851482353bn,
  0xa2bfe8a14cf10364n, 0xa81a664bbc423001n, 0xc24b8b70d0f89791n, 0xc76c51a30654be30n,
  0xd192e819d6ef5218n, 0xd69906245565a910n, 0xf40e35855771202an, 0x106aa07032bbd1b8n,
  0x19a4c116b8d2d0c8n, 0x1e376c085141ab53n, 0x2748774cdf8eeb99n, 0x34b0bcb5e19b48a8n,
  0x391c0cb3c5c95a63n, 0x4ed8aa4ae3418acbn, 0x5b9cca4f7763e373n, 0x682e6ff3d6b2b8a3n,
  0x748f82ee5defb2fcn, 0x78a5636f43172f60n, 0x84c87814a1f0ab72n, 0x8cc702081a6439ecn,
  0x90befffa23631e28n, 0xa4506cebde82bde9n, 0xbef9a3f7b2c67915n, 0xc67178f2e372532bn,
  0xca273eceea26619cn, 0xd186b8c721c0c207n, 0xeada7dd6cde0eb1en, 0xf57d4f7fee6ed178n,
  0x06f067aa72176fban, 0x0a637dc5a2c898a6n, 0x113f9804bef90daen, 0x1b710b35131c471bn,
  0x28db77f523047d84n, 0x32caab7b40c72493n, 0x3c9ebe0a15c9bebcn, 0x431d67c49c100d4cn,
  0x4cc5d4becb3e42b6n, 0x597f299cfc657e2an, 0x5fcb6fab3ad6faecn, 0x6c44198c4a475817n,
];

function rotr64(x: bigint, n: bigint): bigint {
  return ((x >> n) | ((x << (64n - n)) & MASK64)) & MASK64;
}

/** Pure-BigInt FIPS 180-4 SHA-384 (zero node:crypto) for Fulcio Intermediate CA P-384 cert verification. */
export function sha384BytesHex(bytes: Uint8Array): string {
  const bitLen = BigInt(bytes.length) * 8n;
  const paddedLen = Math.ceil((bytes.length + 17) / 128) * 128;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  for (let i = 0; i < 8; i++) {
    padded[paddedLen - 1 - i] = Number((bitLen >> BigInt(i * 8)) & 0xffn);
  }

  let h0 = 0xcbbb9d5dc1059ed8n;
  let h1 = 0x629a292a367cd507n;
  let h2 = 0x9159015a3070dd17n;
  let h3 = 0x152fecd8f70e5939n;
  let h4 = 0x67332667ffc00b31n;
  let h5 = 0x8eb44a8768581511n;
  let h6 = 0xdb0c2e0d64f98fa7n;
  let h7 = 0x47b5481dbefa4fa4n;

  const w = new Array<bigint>(80).fill(0n);
  for (let off = 0; off < paddedLen; off += 128) {
    for (let i = 0; i < 16; i++) {
      let v = 0n;
      for (let j = 0; j < 8; j++) v = (v << 8n) | BigInt(padded[off + i * 8 + j]!);
      w[i] = v;
    }
    for (let i = 16; i < 80; i++) {
      const s0 = rotr64(w[i - 15]!, 1n) ^ rotr64(w[i - 15]!, 8n) ^ (w[i - 15]! >> 7n);
      const s1 = rotr64(w[i - 2]!, 19n) ^ rotr64(w[i - 2]!, 61n) ^ (w[i - 2]! >> 6n);
      w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) & MASK64;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 80; i++) {
      const S1 = rotr64(e, 14n) ^ rotr64(e, 18n) ^ rotr64(e, 41n);
      const ch = (e & f) ^ ((~e & MASK64) & g);
      const t1 = (h + S1 + ch + SHA512_K[i]! + w[i]!) & MASK64;
      const S0 = rotr64(a, 28n) ^ rotr64(a, 34n) ^ rotr64(a, 39n);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) & MASK64;
      h = g; g = f; f = e; e = (d + t1) & MASK64;
      d = c; c = b; b = a; a = (t1 + t2) & MASK64;
    }
    h0 = (h0 + a) & MASK64; h1 = (h1 + b) & MASK64; h2 = (h2 + c) & MASK64; h3 = (h3 + d) & MASK64;
    h4 = (h4 + e) & MASK64; h5 = (h5 + f) & MASK64; h6 = (h6 + g) & MASK64; h7 = (h7 + h) & MASK64;
  }
  return [h0, h1, h2, h3, h4, h5].map((x) => x.toString(16).padStart(16, "0")).join("");
}

// ---------------------------------------------------------------- Safe ASN.1 DER Reader (H2 DoS-Hardened)

const MAX_DER_NODE_LEN = 1 * 1024 * 1024; // 1 MB hard ceiling
const MAX_DER_CHILDREN = 2048;

interface DerNode {
  tag: number;
  offset: number;
  start: number;
  headerLen: number;
  len: number;
  end: number;
  bytes: Uint8Array;
  rawWithHeader: Uint8Array;
}

function readDerNode(buf: Uint8Array, offset: number): DerNode {
  if (offset < 0 || offset >= buf.length) throw new Error("DER truncated");
  const tag = buf[offset]!;
  if (offset + 1 >= buf.length) throw new Error("DER missing length");
  const lenByte = buf[offset + 1]!;
  let len = 0;
  let headerLen = 2;
  if ((lenByte & 0x80) === 0) {
    len = lenByte;
  } else {
    const numOctets = lenByte & 0x7f;
    // Reject indefinite length (0) and >3 octets (prevents signed 32-bit shift overflow DoS H2)
    if (numOctets === 0 || numOctets > 3 || offset + 2 + numOctets > buf.length) {
      throw new Error("DER invalid length encoding");
    }
    for (let i = 0; i < numOctets; i++) {
      len = len * 256 + buf[offset + 2 + i]!;
      if (len > MAX_DER_NODE_LEN) throw new Error("DER node length exceeds cap");
    }
    headerLen = 2 + numOctets;
  }
  const start = offset + headerLen;
  if (len < 0 || len > buf.length - start) throw new Error("DER node exceeds buffer");
  const end = start + len;
  if (end < start || end > buf.length) throw new Error("DER bounds invalid");
  return {
    tag,
    offset,
    start,
    headerLen,
    len,
    end,
    bytes: buf.subarray(start, end),
    rawWithHeader: buf.subarray(offset, end),
  };
}

function readDerChildren(buf: Uint8Array, parent: DerNode): DerNode[] {
  const out: DerNode[] = [];
  let pos = parent.start;
  while (pos < parent.end) {
    if (out.length >= MAX_DER_CHILDREN) throw new Error("DER exceeds maximum children count");
    const child = readDerNode(buf, pos);
    if (child.end <= pos) throw new Error("DER non-advancing child node");
    out.push(child);
    pos = child.end;
  }
  if (pos !== parent.end) throw new Error("DER trailing bytes inside constructed node");
  return out;
}

function decodeOid(bytes: Uint8Array): string {
  if (bytes.length === 0 || bytes.length > 64) return "";
  const first = bytes[0]!;
  const arcs: string[] = [String(Math.floor(first / 40)), String(first % 40)];
  let val = 0n;
  let inArc = false;
  for (let i = 1; i < bytes.length; i++) {
    const b = bytes[i]!;
    val = (val << 7n) | BigInt(b & 0x7f);
    inArc = true;
    if ((b & 0x80) === 0) {
      arcs.push(val.toString());
      val = 0n;
      inArc = false;
    }
  }
  if (inArc) return "";
  return arcs.join(".");
}

function parseAsn1Time(node: DerNode): number {
  const s = bytesToUtf8(node.bytes);
  if (node.tag === 0x17) {
    const m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(s);
    if (!m) throw new Error("invalid ASN.1 UTCTime");
    const yy = Number(m[1]!);
    const year = yy >= 50 ? 1900 + yy : 2000 + yy;
    return Math.floor(Date.UTC(year, Number(m[2]!) - 1, Number(m[3]!), Number(m[4]!), Number(m[5]!), Number(m[6]!)) / 1000);
  }
  if (node.tag === 0x18) {
    const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(s);
    if (!m) throw new Error("invalid ASN.1 GeneralizedTime");
    return Math.floor(
      Date.UTC(Number(m[1]!), Number(m[2]!) - 1, Number(m[3]!), Number(m[4]!), Number(m[5]!), Number(m[6]!)) / 1000,
    );
  }
  throw new Error("unsupported ASN.1 time tag");
}

function decodeDerEcdsaSignature(der: Uint8Array): { r: bigint; s: bigint } {
  const seq = readDerNode(der, 0);
  if (seq.tag !== 0x30 || seq.end !== der.length) throw new Error("ECDSA DER signature must be a SEQUENCE");
  const parts = readDerChildren(der, seq);
  if (parts.length !== 2 || parts[0]!.tag !== 0x02 || parts[1]!.tag !== 0x02) {
    throw new Error("ECDSA DER signature must contain two INTEGERs");
  }
  const parsePosInt = (b: Uint8Array): bigint => {
    if (b.length === 0 || (b[0]! & 0x80) !== 0) throw new Error("invalid ASN.1 positive INTEGER");
    return bytesToBigInt(b);
  };
  return { r: parsePosInt(parts[0]!.bytes), s: parsePosInt(parts[1]!.bytes) };
}

function verifyEcdsaDer(curve: CurveParams, pubPoint: [bigint, bigint], digestHex: string, expectedHexLen: number, derSigBytes: Uint8Array): boolean {
  try {
    if (!isOnCurve(curve, pubPoint)) return false;
    if (digestHex.length !== expectedHexLen || !/^[0-9a-fA-F]+$/.test(digestHex)) return false;
    const { r, s } = decodeDerEcdsaSignature(derSigBytes);
    if (r <= 0n || r >= curve.n || s <= 0n || s >= curve.n) return false;
    const z = BigInt(`0x${digestHex}`);
    const w = modInv(s, curve.n);
    const u1 = mod(z * w, curve.n);
    const u2 = mod(r * w, curve.n);
    const pt = ecAdd(curve, ecMul(curve, u1, [curve.gx, curve.gy]), ecMul(curve, u2, pubPoint));
    if (!pt) return false;
    return mod(pt[0], curve.n) === r;
  } catch {
    return false;
  }
}

/** Verifies an ASN.1 DER ECDSA P-256 signature over a 32-byte SHA-256 digest hex string. */
export function verifyEcdsaP256Der(pubPoint: [bigint, bigint], sha256DigestHex: string, derSigBytes: Uint8Array): boolean {
  return verifyEcdsaDer(CURVE_P256, pubPoint, sha256DigestHex, 64, derSigBytes);
}

/** Verifies an ASN.1 DER ECDSA P-384 signature over a 48-byte SHA-384 digest hex string. */
export function verifyEcdsaP384Der(pubPoint: [bigint, bigint], sha384DigestHex: string, derSigBytes: Uint8Array): boolean {
  return verifyEcdsaDer(CURVE_P384, pubPoint, sha384DigestHex, 96, derSigBytes);
}

export interface ParsedFulcioCert {
  issuerO: string | null;
  issuerCn: string | null;
  notBeforeSec: number;
  notAfterSec: number;
  publicKeyP256: [bigint, bigint];
  sanUris: string[];
  oidcIssuer: string | null;
  sourceRepositoryUri: string | null;
  sourceRepositoryDigest: string | null;
  sourceRepositoryRef: string | null;
  buildSignerUri: string | null;
  /** Raw DER bytes of TBSCertificate for CA signature verification. */
  tbsRawBytes: Uint8Array;
  /** Certificate signatureAlgorithm OID (e.g., 1.2.840.10045.4.3.3 = ecdsa-with-SHA384). */
  certSigAlgOid: string;
  /** Raw DER ECDSA signature bytes from X.509 signatureValue BIT STRING. */
  certSignatureDer: Uint8Array;
}

/** Parses a PEM-encoded X.509 Fulcio certificate structurally using hardened ASN.1 DER (zero node:crypto). */
export function parseFulcioCertPem(pem: string): ParsedFulcioCert {
  const m = /-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----/.exec(pem);
  if (!m) throw new Error("missing PEM CERTIFICATE block");
  const der = decodeBase64(m[1]!);
  const certSeq = readDerNode(der, 0);
  if (certSeq.tag !== 0x30 || certSeq.end !== der.length) throw new Error("X.509 certificate root must be SEQUENCE");
  const certParts = readDerChildren(der, certSeq);
  if (certParts.length !== 3) throw new Error("X.509 certificate must have 3 top-level parts");
  const tbs = certParts[0]!;
  const sigAlgNode = certParts[1]!;
  const sigValNode = certParts[2]!;
  if (tbs.tag !== 0x30 || sigAlgNode.tag !== 0x30 || sigValNode.tag !== 0x03) {
    throw new Error("malformed X.509 certificate structure");
  }
  if (sigValNode.bytes.length < 2 || sigValNode.bytes[0] !== 0x00) {
    throw new Error("invalid X.509 signatureValue BIT STRING");
  }
  const certSigAlgOids = readDerChildren(der, sigAlgNode)
    .filter((n) => n.tag === 0x06)
    .map((n) => decodeOid(n.bytes));
  const certSigAlgOid = certSigAlgOids[0] ?? "";
  const certSignatureDer = sigValNode.bytes.subarray(1);

  const tbsChildren = readDerChildren(der, tbs);
  let idx = 0;
  if (tbsChildren[0]?.tag === 0xa0) idx = 1;
  const issuerNode = tbsChildren[idx + 2];
  const validityNode = tbsChildren[idx + 3];
  const spkiNode = tbsChildren[idx + 5];
  if (!issuerNode || !validityNode || !spkiNode) throw new Error("incomplete TBSCertificate fields");

  let issuerO: string | null = null;
  let issuerCn: string | null = null;
  for (const rdn of readDerChildren(der, issuerNode)) {
    if (rdn.tag !== 0x31) continue;
    for (const atv of readDerChildren(der, rdn)) {
      if (atv.tag !== 0x30) continue;
      const kv = readDerChildren(der, atv);
      if (kv.length < 2 || kv[0]!.tag !== 0x06) continue;
      const oid = decodeOid(kv[0]!.bytes);
      const val = bytesToUtf8(kv[1]!.bytes);
      if (oid === "2.5.4.10") issuerO = val;
      if (oid === "2.5.4.3") issuerCn = val;
    }
  }

  const valParts = readDerChildren(der, validityNode);
  if (valParts.length !== 2) throw new Error("invalid X.509 validity");
  const notBeforeSec = parseAsn1Time(valParts[0]!);
  const notAfterSec = parseAsn1Time(valParts[1]!);

  const spkiParts = readDerChildren(der, spkiNode);
  if (spkiParts.length < 2 || spkiParts[0]!.tag !== 0x30 || spkiParts[1]!.tag !== 0x03) {
    throw new Error("invalid SubjectPublicKeyInfo");
  }
  const algOids = readDerChildren(der, spkiParts[0]!)
    .filter((n) => n.tag === 0x06)
    .map((n) => decodeOid(n.bytes));
  if (algOids[0] !== "1.2.840.10045.2.1" || algOids[1] !== "1.2.840.10045.3.1.7") {
    throw new Error("certificate public key is not EC P-256 (prime256v1)");
  }
  const bitStr = spkiParts[1]!.bytes;
  if (bitStr.length !== 66 || bitStr[0] !== 0x00 || bitStr[1] !== 0x04) {
    throw new Error("expected uncompressed 65-byte EC P-256 public key");
  }
  const publicKeyP256: [bigint, bigint] = [
    bytesToBigInt(bitStr.subarray(2, 34)),
    bytesToBigInt(bitStr.subarray(34, 66)),
  ];
  if (!isOnCurve(CURVE_P256, publicKeyP256)) throw new Error("certificate EC public key is not on P-256");

  const sanUris: string[] = [];
  let oidcIssuer: string | null = null;
  let sourceRepositoryUri: string | null = null;
  let sourceRepositoryDigest: string | null = null;
  let sourceRepositoryRef: string | null = null;
  let buildSignerUri: string | null = null;

  const extWrapper = tbsChildren.find((n) => n.tag === 0xa3);
  if (extWrapper) {
    const extSeq = readDerNode(der, extWrapper.start);
    if (extSeq.tag === 0x30) {
      for (const ext of readDerChildren(der, extSeq)) {
        if (ext.tag !== 0x30) continue;
        const fields = readDerChildren(der, ext);
        if (fields.length < 2 || fields[0]!.tag !== 0x06) continue;
        const oid = decodeOid(fields[0]!.bytes);
        const oct = fields[fields.length - 1]!;
        if (oct.tag !== 0x04) continue;

        if (oid === "2.5.29.17") {
          try {
            const gnSeq = readDerNode(oct.bytes, 0);
            for (const gn of readDerChildren(oct.bytes, gnSeq)) {
              if (gn.tag === 0x86) sanUris.push(bytesToUtf8(gn.bytes));
            }
          } catch {
            // ignore malformed SAN entry
          }
        } else if (oid.startsWith("1.3.6.1.4.1.57264.1.")) {
          let text = "";
          if (oct.bytes.length >= 2 && oct.bytes[0] === 0x0c) {
            try {
              text = bytesToUtf8(readDerNode(oct.bytes, 0).bytes);
            } catch {
              text = bytesToUtf8(oct.bytes);
            }
          } else {
            text = bytesToUtf8(oct.bytes);
          }
          if (oid === "1.3.6.1.4.1.57264.1.1" || oid === "1.3.6.1.4.1.57264.1.8") oidcIssuer = text;
          if (oid === "1.3.6.1.4.1.57264.1.9") buildSignerUri = text;
          if (oid === "1.3.6.1.4.1.57264.1.12") sourceRepositoryUri = text;
          if (oid === "1.3.6.1.4.1.57264.1.13") sourceRepositoryDigest = text;
          if (oid === "1.3.6.1.4.1.57264.1.14") sourceRepositoryRef = text;
        }
      }
    }
  }

  return {
    issuerO,
    issuerCn,
    notBeforeSec,
    notAfterSec,
    publicKeyP256,
    sanUris,
    oidcIssuer,
    sourceRepositoryUri,
    sourceRepositoryDigest,
    sourceRepositoryRef,
    buildSignerUri,
    tbsRawBytes: tbs.rawWithHeader,
    certSigAlgOid,
    certSignatureDer,
  };
}

// ---------------------------------------------------------------- Digest.txt & Sigstore Bundle Verifier

export interface ParsedEnclaveDigestTxt {
  imageDigest: string;
  imageSha256: string;
  gitCommitSha: string;
  rawCanonical: string;
  fileSha256: string;
}

export function parseEnclaveDigestTxt(raw: string): ParsedEnclaveDigestTxt {
  if (raw.includes("\r")) {
    throw new Error("digest.txt must use LF line endings (raw bytes are hashed verbatim without CRLF normalization)");
  }
  const lines = raw.split("\n").filter((l) => l.length > 0);
  if (lines.length !== 2) {
    throw new Error("digest.txt must contain exactly 2 non-empty lines (sha256:<imageDigest> and <40-hex gitCommitSha>)");
  }
  const line1 = lines[0]!;
  const line2 = lines[1]!;
  if (!/^sha256:[0-9a-f]{64}$/.test(line1)) {
    throw new Error("digest.txt line 1 must match sha256:<64 lowercase hex>");
  }
  if (!/^[0-9a-f]{40}$/.test(line2)) {
    throw new Error("digest.txt line 2 must be a 40-char lowercase git commit SHA");
  }
  return {
    imageDigest: line1,
    imageSha256: line1.slice("sha256:".length),
    gitCommitSha: line2,
    rawCanonical: raw,
    fileSha256: sha256Hex(raw),
  };
}

export interface EnclaveAttestationResult {
  ok: boolean;
  format: "cosign-rekor-bundle" | "sigstore-dsse-bundle" | "unknown";
  imageDigest: string | null;
  gitCommitSha: string | null;
  digestFileSha256: string | null;
  workflowUri: string | null;
  oidcIssuer: string | null;
  certIssuer: string | null;
  certValidFromUtc: string | null;
  certValidToUtc: string | null;
  rekorLogIndex: number | null;
  rekorIntegratedAtUtc: string | null;
  rekorLogId: string | null;
  checks: {
    digestTxtValid: boolean;
    payloadDigestMatched: boolean;
    ecdsaP256SignatureOk: boolean;
    fulcioCaSignatureOk: boolean;
    rekorSetSignatureOk: boolean;
    fulcioIdentityOk: boolean;
    commitShaMatched: boolean;
    rekorWindowOk: boolean;
  };
  problems: string[];
  offlineTrustBoundaries: string[];
}

export const ENCLAVE_OFFLINE_TRUST_BOUNDARIES: string[] = [
  "Cryptographically verified offline against pinned Sigstore keys: (1) Fulcio Intermediate CA ECDSA P-384/SHA-384 signature on the leaf X.509 cert (blocks self-signed certs), (2) Rekor v1 ECDSA P-256/SHA-256 SignedEntryTimestamp over canonical log entry (blocks forged SETs), (3) leaf ECDSA P-256 signature over digest.txt, and (4) exact Hinkal production workflow SAN (enclave-api-attestation.yml / enclaveApiGcp.yaml @ production-api-v1) + GitHub OIDC + commit SHA parity.",
  "Static trust-root caveat: Fulcio Intermediate CA (valid 2022–2031) and Rekor v1 public keys are pinned statically (no live Sigstore TUF root rotation or Certificate Transparency SCT / Rekor Merkle inclusion proof check offline).",
  "Runtime attestation boundary (Layer 4): in /offline.html (connect-src 'none'), live runtime checks are disabled by design; on / or /pay, Veilroll cross-binds Layer 4 live GCP Confidential Space AMD SEV RS256 JWT (/attestation?nonce=<uuid>) directly against this offline Sigstore imageDigest.",
];

function computeDssePae(payloadType: string, payloadBytes: Uint8Array): Uint8Array {
  const ptBytes = toUtf8Bytes(payloadType);
  const prefix = toUtf8Bytes(`DSSEv1 ${ptBytes.length} `);
  const mid = toUtf8Bytes(` ${payloadBytes.length} `);
  const out = new Uint8Array(prefix.length + ptBytes.length + mid.length + payloadBytes.length);
  out.set(prefix, 0);
  out.set(ptBytes, prefix.length);
  out.set(mid, prefix.length + ptBytes.length);
  out.set(payloadBytes, prefix.length + ptBytes.length + mid.length);
  return out;
}

function verifyFulcioLeafAgainstPinnedCa(cert: ParsedFulcioCert): boolean {
  // 1.2.840.10045.4.3.3 = ecdsa-with-SHA384 (Sigstore Fulcio Intermediate CA)
  if (cert.certSigAlgOid !== "1.2.840.10045.4.3.3") return false;
  const tbsHash = sha384BytesHex(cert.tbsRawBytes);
  return verifyEcdsaP384Der(PINNED_FULCIO_INTERMEDIATE_P384_PUBKEY, tbsHash, cert.certSignatureDer);
}

/**
 * Verifies a Hinkal-API-Enclave attestation (`digest.txt` + `bundle.json`) completely offline
 * with real Fulcio CA P-384 + Rekor SET P-256 + Leaf Artifact P-256 cryptographic checks.
 */
export function verifyEnclaveAttestation(args: {
  digestTxt: string;
  bundleJson: string;
  expectedWorkflowPrefix?: string;
  expectedOidcIssuer?: string;
}): EnclaveAttestationResult {
  const expectedWorkflowPrefix = args.expectedWorkflowPrefix ?? DEFAULT_HINKAL_WORKFLOW_PREFIX;
  const expectedOidcIssuer = args.expectedOidcIssuer ?? GITHUB_ACTIONS_OIDC_ISSUER;
  const problems: string[] = [];
  const checks = {
    digestTxtValid: false,
    payloadDigestMatched: false,
    ecdsaP256SignatureOk: false,
    fulcioCaSignatureOk: false,
    rekorSetSignatureOk: false,
    fulcioIdentityOk: false,
    commitShaMatched: false,
    rekorWindowOk: false,
  };

  let parsedDigest: ParsedEnclaveDigestTxt | null = null;
  try {
    parsedDigest = parseEnclaveDigestTxt(args.digestTxt);
    checks.digestTxtValid = true;
  } catch (e) {
    problems.push(`digest.txt invalid: ${(e as Error).message}`);
  }

  let rawBundle: Record<string, unknown> | null = null;
  try {
    const parsed = parseSafeJson(args.bundleJson, 512 * 1024);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("bundle.json must be a JSON object");
    }
    rawBundle = parsed as Record<string, unknown>;
  } catch (e) {
    problems.push(`bundle.json parse error: ${(e as Error).message}`);
  }

  const baseResult: EnclaveAttestationResult = {
    ok: false,
    format: "unknown",
    imageDigest: parsedDigest?.imageDigest ?? null,
    gitCommitSha: parsedDigest?.gitCommitSha ?? null,
    digestFileSha256: parsedDigest?.fileSha256 ?? null,
    workflowUri: null,
    oidcIssuer: null,
    certIssuer: null,
    certValidFromUtc: null,
    certValidToUtc: null,
    rekorLogIndex: null,
    rekorIntegratedAtUtc: null,
    rekorLogId: null,
    checks,
    problems,
    offlineTrustBoundaries: [...ENCLAVE_OFFLINE_TRUST_BOUNDARIES],
  };

  if (!rawBundle || !parsedDigest) return baseResult;

  // Format A: Hinkal cosign bundle (`base64Signature` + `cert` + `rekorBundle`)
  if (
    typeof rawBundle.base64Signature === "string" &&
    typeof rawBundle.cert === "string" &&
    rawBundle.rekorBundle &&
    typeof rawBundle.rekorBundle === "object"
  ) {
    baseResult.format = "cosign-rekor-bundle";
    let cert: ParsedFulcioCert | null = null;
    try {
      const pem = bytesToUtf8(decodeBase64(rawBundle.cert));
      cert = parseFulcioCertPem(pem);
      baseResult.certIssuer = [cert.issuerO ? `O=${cert.issuerO}` : null, cert.issuerCn ? `CN=${cert.issuerCn}` : null]
        .filter(Boolean)
        .join(", ");
      baseResult.certValidFromUtc = new Date(cert.notBeforeSec * 1000).toISOString();
      baseResult.certValidToUtc = new Date(cert.notAfterSec * 1000).toISOString();
      baseResult.workflowUri = cert.sanUris[0] ?? cert.buildSignerUri ?? null;
      baseResult.oidcIssuer = cert.oidcIssuer;
    } catch (e) {
      problems.push(`Fulcio X.509 certificate parse error: ${(e as Error).message}`);
    }

    if (cert) {
      // 1. Verify leaf X.509 TBSCertificate was ACTUALLY signed by pinned Sigstore Fulcio Intermediate CA (P-384/SHA-384)
      checks.fulcioCaSignatureOk = verifyFulcioLeafAgainstPinnedCa(cert);
      if (!checks.fulcioCaSignatureOk) {
        problems.push("Fulcio X.509 certificate signature FAILED against pinned Sigstore Fulcio Intermediate CA (self-signed or untrusted CA rejected)");
      }

      // 2. Verify ECDSA P-256 signature over exact digest.txt SHA-256
      try {
        const sigBytes = decodeBase64(rawBundle.base64Signature);
        checks.ecdsaP256SignatureOk = verifyEcdsaP256Der(cert.publicKeyP256, parsedDigest.fileSha256, sigBytes);
        if (!checks.ecdsaP256SignatureOk) {
          problems.push("ECDSA P-256 artifact signature verification FAILED over digest.txt");
        }
      } catch (e) {
        problems.push(`signature decode error: ${(e as Error).message}`);
      }

      // 3. Exact Hinkal production workflow SAN + OID .14 ref + GitHub OIDC + commit SHA check
      const isDefaultExpected = args.expectedWorkflowPrefix === undefined;
      const sanMatch = isDefaultExpected
        ? cert.sanUris.some((u) => ALLOWED_HINKAL_PRODUCTION_WORKFLOWS.includes(u))
        : cert.sanUris.some((u) => u === expectedWorkflowPrefix || u.startsWith(expectedWorkflowPrefix));
      const refMatch =
        !isDefaultExpected || cert.sourceRepositoryRef === DEFAULT_HINKAL_SOURCE_REF;
      const issuerMatch = cert.oidcIssuer === expectedOidcIssuer;
      checks.fulcioIdentityOk = sanMatch && refMatch && issuerMatch;
      if (!sanMatch) problems.push(`Fulcio SAN URI does not match expected workflow (${expectedWorkflowPrefix})`);
      if (!refMatch) problems.push(`Fulcio sourceRepositoryRef (OID .14) mismatch (expected ${DEFAULT_HINKAL_SOURCE_REF})`);
      if (!issuerMatch) problems.push(`Fulcio OIDC issuer mismatch (expected ${expectedOidcIssuer})`);

      if (cert.sourceRepositoryDigest) {
        checks.commitShaMatched = cert.sourceRepositoryDigest.toLowerCase() === parsedDigest.gitCommitSha.toLowerCase();
        if (!checks.commitShaMatched) {
          problems.push("Fulcio certificate commit SHA extension does not match digest.txt line 2");
        }
      } else {
        problems.push("Fulcio certificate missing sourceRepositoryDigest (OID 1.3.6.1.4.1.57264.1.13)");
      }
    }

    // 4. Rekor transparency log payload parity + REAL ECDSA P-256 SET verification against pinned Rekor v1 key
    try {
      const rb = rawBundle.rekorBundle as Record<string, unknown>;
      const payload = rb.Payload as Record<string, unknown> | undefined;
      if (!payload || typeof payload !== "object" || typeof payload.body !== "string") {
        throw new Error("rekorBundle.Payload.body missing");
      }
      const integratedTime = typeof payload.integratedTime === "number" ? payload.integratedTime : NaN;
      const logIndex = typeof payload.logIndex === "number" ? payload.logIndex : NaN;
      const rawLogId = typeof payload.logID === "string" ? payload.logID.toLowerCase() : "";
      if (!Number.isSafeInteger(integratedTime) || integratedTime <= 0) throw new Error("invalid rekor integratedTime");
      if (!Number.isSafeInteger(logIndex) || logIndex < 0) throw new Error("invalid rekor logIndex");
      baseResult.rekorLogIndex = logIndex;
      baseResult.rekorIntegratedAtUtc = new Date(integratedTime * 1000).toISOString();
      baseResult.rekorLogId = /^[0-9a-f]{64}$/.test(rawLogId) ? rawLogId : null;

      const bodyObj = parseSafeJson(bytesToUtf8(decodeBase64(payload.body)), 256 * 1024) as Record<string, unknown>;
      const spec = bodyObj.spec as Record<string, unknown> | undefined;
      const dataHash = (spec?.data as Record<string, unknown> | undefined)?.hash as Record<string, unknown> | undefined;
      const sigObj = spec?.signature as Record<string, unknown> | undefined;
      const pubObj = sigObj?.publicKey as Record<string, unknown> | undefined;

      const rekorAlgo = String(dataHash?.algorithm ?? "").toLowerCase();
      const rekorHashVal = String(dataHash?.value ?? "").toLowerCase();
      const rekorSigContent = String(sigObj?.content ?? "");
      const rekorCertContent = String(pubObj?.content ?? "");

      const hashMatches = rekorAlgo === "sha256" && rekorHashVal === parsedDigest.fileSha256;
      const sigMatches = rekorSigContent === rawBundle.base64Signature;
      const certMatches = rekorCertContent === rawBundle.cert;
      checks.payloadDigestMatched = hashMatches && sigMatches && certMatches;
      if (!hashMatches) problems.push("Rekor hashedrekord SHA-256 does not match digest.txt SHA-256");
      if (!sigMatches) problems.push("Rekor hashedrekord signature does not match bundle.base64Signature");
      if (!certMatches) problems.push("Rekor hashedrekord publicKey cert does not match bundle.cert");

      const inCertWindow = Boolean(cert && integratedTime >= cert.notBeforeSec && integratedTime <= cert.notAfterSec);
      const knownLog = rawLogId === SIGSTORE_PUBLIC_REKOR_V1_LOG_ID;
      checks.rekorWindowOk = inCertWindow && knownLog;
      if (!inCertWindow) problems.push("Rekor integratedTime falls outside Fulcio certificate validity window");
      if (!knownLog) problems.push("Rekor logID does not match pinned Sigstore Rekor v1 logID");

      // Cryptographically verify Rekor SignedEntryTimestamp (ECDSA P-256 / SHA-256 over canonical JSON)
      if (typeof rb.SignedEntryTimestamp === "string" && knownLog) {
        const canonicalPayload = JSON.stringify({
          body: payload.body,
          integratedTime,
          logID: payload.logID,
          logIndex,
        });
        const setDigestHex = sha256Hex(canonicalPayload);
        const setSigBytes = decodeBase64(rb.SignedEntryTimestamp);
        checks.rekorSetSignatureOk = verifyEcdsaP256Der(PINNED_REKOR_V1_P256_PUBKEY, setDigestHex, setSigBytes);
      }
      if (!checks.rekorSetSignatureOk) {
        problems.push("Rekor SignedEntryTimestamp ECDSA P-256 signature FAILED against pinned Sigstore Rekor v1 public key");
      }
    } catch (e) {
      problems.push(`Rekor bundle error: ${(e as Error).message}`);
    }

    baseResult.ok =
      problems.length === 0 &&
      checks.digestTxtValid &&
      checks.payloadDigestMatched &&
      checks.ecdsaP256SignatureOk &&
      checks.fulcioCaSignatureOk &&
      checks.rekorSetSignatureOk &&
      checks.fulcioIdentityOk &&
      checks.commitShaMatched &&
      checks.rekorWindowOk;
    return baseResult;
  }

  // Format B: Sigstore v0.3 DSSE envelope bundle (`dsseEnvelope` + `verificationMaterial`)
  if (rawBundle.dsseEnvelope && typeof rawBundle.dsseEnvelope === "object") {
    baseResult.format = "sigstore-dsse-bundle";
    try {
      const dsse = rawBundle.dsseEnvelope as Record<string, unknown>;
      const payloadType = typeof dsse.payloadType === "string" ? dsse.payloadType : "";
      const payloadB64 = typeof dsse.payload === "string" ? dsse.payload : "";
      const sigs = Array.isArray(dsse.signatures) ? (dsse.signatures as Record<string, unknown>[]) : [];
      if (payloadType !== "application/vnd.in-toto+json") {
        problems.push("DSSE payloadType must be application/vnd.in-toto+json");
      }
      if (!payloadB64 || sigs.length === 0) {
        throw new Error("dsseEnvelope requires payload and at least one signature");
      }
      const payloadBytes = decodeBase64(payloadB64);
      const stmt = parseSafeJson(bytesToUtf8(payloadBytes), 256 * 1024) as Record<string, unknown>;
      const subjects = Array.isArray(stmt.subject) ? (stmt.subject as Record<string, unknown>[]) : [];
      const digestMatched = subjects.some((s) => {
        const d = s?.digest as Record<string, unknown> | undefined;
        return (
          typeof d?.sha256 === "string" &&
          (d.sha256.toLowerCase() === parsedDigest!.imageSha256 || d.sha256.toLowerCase() === parsedDigest!.fileSha256)
        );
      });
      checks.payloadDigestMatched = digestMatched;
      if (!digestMatched) problems.push("DSSE in-toto statement subject.digest.sha256 does not match digest.txt");

      const vm = rawBundle.verificationMaterial as Record<string, unknown> | undefined;
      const certRaw = (vm?.certificate as Record<string, unknown> | undefined)?.rawBytes;
      if (typeof certRaw === "string" && typeof sigs[0]?.sig === "string") {
        const pemOrDer = decodeBase64(certRaw);
        const pemText = bytesToUtf8(pemOrDer).includes("BEGIN CERTIFICATE")
          ? bytesToUtf8(pemOrDer)
          : `-----BEGIN CERTIFICATE-----\n${certRaw}\n-----END CERTIFICATE-----`;
        const cert = parseFulcioCertPem(pemText);
        baseResult.workflowUri = cert.sanUris[0] ?? cert.buildSignerUri ?? null;
        baseResult.oidcIssuer = cert.oidcIssuer;
        checks.fulcioCaSignatureOk = verifyFulcioLeafAgainstPinnedCa(cert);
        if (!checks.fulcioCaSignatureOk) {
          problems.push("DSSE Fulcio certificate signature FAILED against pinned Sigstore Fulcio Intermediate CA");
        }
        const paeHash = sha256BytesHex(computeDssePae(payloadType, payloadBytes));
        checks.ecdsaP256SignatureOk = verifyEcdsaP256Der(cert.publicKeyP256, paeHash, decodeBase64(sigs[0].sig));
        if (!checks.ecdsaP256SignatureOk) problems.push("DSSE PAE ECDSA P-256 signature verification FAILED");
        const isDefaultDsse = args.expectedWorkflowPrefix === undefined;
        const dsseSanMatch = isDefaultDsse
          ? cert.sanUris.some((u) => ALLOWED_HINKAL_PRODUCTION_WORKFLOWS.includes(u))
          : cert.sanUris.some((u) => u === expectedWorkflowPrefix || u.startsWith(expectedWorkflowPrefix));
        const dsseRefMatch =
          !isDefaultDsse || cert.sourceRepositoryRef === DEFAULT_HINKAL_SOURCE_REF;
        checks.fulcioIdentityOk = dsseSanMatch && dsseRefMatch && cert.oidcIssuer === expectedOidcIssuer;
        if (!checks.fulcioIdentityOk) problems.push("DSSE Fulcio certificate identity/ref does not match expected Hinkal workflow/OIDC");
        checks.commitShaMatched = cert.sourceRepositoryDigest
          ? cert.sourceRepositoryDigest.toLowerCase() === parsedDigest.gitCommitSha.toLowerCase()
          : false;
        if (!checks.commitShaMatched) problems.push("DSSE Fulcio commit SHA does not match digest.txt");

        const tlog = (vm?.tlogEntries as Record<string, unknown>[] | undefined)?.[0];
        const integ = typeof tlog?.integratedTime === "string" ? Number(tlog.integratedTime) : Number(tlog?.integratedTime ?? NaN);
        const logIndex = typeof tlog?.logIndex === "string" ? Number(tlog.logIndex) : Number(tlog?.logIndex ?? NaN);
        const logIdObj = tlog?.logId as Record<string, unknown> | undefined;
        const logIdKeyId = typeof logIdObj?.keyId === "string" ? bytesToHexLower(decodeBase64(logIdObj.keyId)) : "";
        const canonicalizedBody = typeof tlog?.canonicalizedBody === "string" ? tlog.canonicalizedBody : "";
        const signedEntryTimestamp =
          typeof (tlog?.inclusionPromise as Record<string, unknown> | undefined)?.signedEntryTimestamp === "string"
            ? ((tlog?.inclusionPromise as Record<string, unknown>).signedEntryTimestamp as string)
            : "";

        baseResult.rekorLogId = /^[0-9a-f]{64}$/.test(logIdKeyId) ? logIdKeyId : null;
        checks.rekorWindowOk =
          Number.isSafeInteger(integ) &&
          integ >= cert.notBeforeSec &&
          integ <= cert.notAfterSec &&
          logIdKeyId === SIGSTORE_PUBLIC_REKOR_V1_LOG_ID;
        if (Number.isSafeInteger(integ)) baseResult.rekorIntegratedAtUtc = new Date(integ * 1000).toISOString();
        if (!checks.rekorWindowOk) problems.push("DSSE tlogEntry missing, wrong logID, or outside certificate validity");

        if (canonicalizedBody && signedEntryTimestamp && Number.isSafeInteger(logIndex) && logIdKeyId === SIGSTORE_PUBLIC_REKOR_V1_LOG_ID) {
          // Bind canonicalizedBody content to THIS exact DSSE payload hash, signature, and Fulcio certificate (N3)
          const tlogBodyObj = parseSafeJson(bytesToUtf8(decodeBase64(canonicalizedBody)), 256 * 1024) as Record<string, unknown>;
          const tlogKind = String(tlogBodyObj.kind ?? "").toLowerCase();
          const tlogSpec = tlogBodyObj.spec as Record<string, unknown> | undefined;
          const payloadBytesSha256 = sha256BytesHex(payloadBytes);
          const leafCertB64 = certRaw.replace(/\s+/g, "");
          const leafPemB64 = pemText.trim();

          let tlogBodyBound = false;
          if (tlogKind === "dsse" && tlogSpec) {
            const pHash = (tlogSpec.payloadHash as Record<string, unknown> | undefined);
            const sigArr = Array.isArray(tlogSpec.signatures) ? (tlogSpec.signatures as Record<string, unknown>[]) : [];
            const firstSig = sigArr[0];
            const hashOk = String(pHash?.algorithm ?? "").toLowerCase() === "sha256" && String(pHash?.value ?? "").toLowerCase() === payloadBytesSha256;
            const sigOk = typeof firstSig?.signature === "string" && firstSig.signature === sigs[0].sig;
            const verifRaw = typeof firstSig?.verifier === "string" ? firstSig.verifier : "";
            const verifDecoded = verifRaw ? bytesToUtf8(decodeBase64(verifRaw)).trim() : "";
            const certOk = verifRaw.replace(/\s+/g, "") === leafCertB64 || verifDecoded === leafPemB64;
            tlogBodyBound = hashOk && sigOk && certOk;
          } else if (tlogKind === "intoto" && tlogSpec) {
            const content = tlogSpec.content as Record<string, unknown> | undefined;
            const pHash = content?.payloadHash as Record<string, unknown> | undefined;
            const env = content?.envelope as Record<string, unknown> | undefined;
            const envSigs = Array.isArray(env?.signatures) ? (env.signatures as Record<string, unknown>[]) : [];
            const firstSig = envSigs[0];
            const hashOk = String(pHash?.algorithm ?? "").toLowerCase() === "sha256" && String(pHash?.value ?? "").toLowerCase() === payloadBytesSha256;
            const sigOk =
              typeof firstSig?.sig === "string" &&
              (firstSig.sig === sigs[0].sig || bytesToUtf8(decodeBase64(firstSig.sig)) === sigs[0].sig);
            const pubRaw = typeof firstSig?.publicKey === "string" ? firstSig.publicKey : "";
            const pubDecoded = pubRaw ? bytesToUtf8(decodeBase64(pubRaw)).trim() : "";
            const certOk = pubRaw.replace(/\s+/g, "") === leafCertB64 || pubDecoded === leafPemB64;
            tlogBodyBound = hashOk && sigOk && certOk;
          }

          if (!tlogBodyBound) {
            problems.push("DSSE tlogEntry canonicalizedBody is NOT bound to this DSSE payloadHash, signature, and Fulcio certificate");
          } else {
            const canon = JSON.stringify({
              body: canonicalizedBody,
              integratedTime: integ,
              logID: logIdKeyId,
              logIndex,
            });
            checks.rekorSetSignatureOk = verifyEcdsaP256Der(
              PINNED_REKOR_V1_P256_PUBKEY,
              sha256Hex(canon),
              decodeBase64(signedEntryTimestamp),
            );
          }
        }
        if (!checks.rekorSetSignatureOk) {
          problems.push("DSSE tlogEntry SignedEntryTimestamp FAILED against pinned Sigstore Rekor v1 public key");
        }
      } else {
        problems.push("DSSE bundle missing verificationMaterial.certificate.rawBytes or signature");
      }
    } catch (e) {
      problems.push(`DSSE bundle error: ${(e as Error).message}`);
    }
    baseResult.ok =
      problems.length === 0 &&
      checks.digestTxtValid &&
      checks.payloadDigestMatched &&
      checks.ecdsaP256SignatureOk &&
      checks.fulcioCaSignatureOk &&
      checks.rekorSetSignatureOk &&
      checks.fulcioIdentityOk &&
      checks.commitShaMatched &&
      checks.rekorWindowOk;
    return baseResult;
  }

  problems.push("unsupported bundle.json format (expected cosign rekorBundle or Sigstore v0.3 dsseEnvelope)");
  return baseResult;
}

function bytesToHexLower(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

// ---------------------------------------------------------------- Layer 4: Live GCP Confidential Space AMD SEV JWT Verifier

export const GCP_CONFIDENTIAL_SPACE_ISSUER = "https://confidentialcomputing.googleapis.com";
export const GCP_CONFIDENTIAL_SPACE_JWKS_URI =
  "https://www.googleapis.com/service_accounts/v1/metadata/jwk/signer@confidentialspace-sign.iam.gserviceaccount.com";

export interface PinnedRsaJwk {
  kid: string;
  kty: "RSA";
  alg: "RS256";
  use: "sig";
  n: string;
  e: string;
}

/**
 * Official Google Confidential Space OIDC RSA-2048 public signing keys fetched on 2026-12-30 from
 * `signer@confidentialspace-sign.iam.gserviceaccount.com`. Embedded statically so browsers can
 * cryptographically verify the RS256 JWT signature via WebCrypto even though Google's JWKS endpoint
 * does not emit CORS headers (`Access-Control-Allow-Origin`).
 */
export const PINNED_GCP_CONFIDENTIAL_SPACE_JWKS: readonly PinnedRsaJwk[] = [
  {
    kid: "1be6ff7287d640316ddc929e1a8b21fbca7e54e7",
    alg: "RS256",
    kty: "RSA",
    use: "sig",
    n: "wN8cCOiG25yyEDaq-KuxykXzUqDfiFgpaRhBoHQqWn2ocr3WspS1t5ToaBWhF9brM9IQwQ3qsdbkAkn9goIoHPqepPnMvpvk5wdow_ummRQ2TvsDUcodf0TCQ9PXDpG76_pOQ7XbQo808Apomh0Tk45_xqWPH2GSAGNd-Mv3M8M5jGO36Y5oIuWAiy617PazWzsc75XYBvMpvLdO9TDdkasw-ke1xHODhybJD6v7ng-g3xZPXiPxmhu7f_Qcxe--5bVN1b9iq__0EGfoRpVgCUusl8b8UmpMJsuvZUNqTdpTXKAC_2GrIXaVTicf35tX1bDmBOFWDsiham82ub8UGw",
    e: "AQAB",
  },
  {
    kid: "c691621e2335a946ba9e6f0b16898f8d0f859aec",
    alg: "RS256",
    kty: "RSA",
    use: "sig",
    n: "0kxRMoPTJ_Fs-jMzTBJG-OBt_VM6o4dZNm0xr4JIQ_6UmM9ZCn7ILGgrL-Vyt6S2Lw0RkBJvsj3WcBvMsj5TM5wc-nT5v5Fd02B0jWsoce1CEhFIS06OGjQoqJEWF8g9_G1t0P4LxNMQzjeN-TokSq6__DacY67Dijue-V0wRUFkoLcdwtmCnwQ6RgQnXw9saM4jYhJmDVsL6SXfzfwI39wSqyEX-yY9s4v6L4G5gpNAsxyqv33w5GOmh9fFVxkGlZVIsW8Gz3P2Ngg-Lc-MFNrnPXDPy65D43tXqwC7wKMuJpGXoktFk_VorJu7vrjrcbEF0av7ArjafCL3BE5Eqw",
    e: "AQAB",
  },
] as const;

export interface LiveAttestationApiPayload {
  jwt: string;
  imageDigest?: string;
  nonce?: string;
  verificationPublicKey?: string;
  responseBinding?: { status?: number; requestHash?: string };
}

export interface LiveEnclaveAttestationResult {
  ok: boolean;
  issuer: string | null;
  kid: string | null;
  hwmodel: string | null;
  hwmodelNote: string | null;
  secboot: boolean | null;
  dbgstat: string | null;
  eatNonce: string | null;
  jwtImageDigest: string | null;
  apiImageDigest: string | null;
  imageReference: string | null;
  verificationPublicKey: string | null;
  issuedAtUtc: string | null;
  expiresAtUtc: string | null;
  rotatedFromPinnedSnapshot: boolean;
  rs256Status: "VERIFIED_WEBCRYPTO" | "KEY_ROTATED_UNPINNED" | "INVALID_SIGNATURE" | "WEBCRYPTO_UNAVAILABLE";
  checks: {
    jwtParsed: boolean;
    issuerOk: boolean;
    hwmodelOk: boolean;
    secbootOk: boolean;
    dbgstatOk: boolean;
    nonceMatched: boolean;
    notExpired: boolean;
    rs256SignatureOk: boolean;
    imageDigestMatchedSigstore: boolean;
    verificationKeyBoundToAud: boolean | null;
  };
  problems: string[];
}

export function decodeBase64Url(raw: string): Uint8Array {
  const b64 = raw.replace(/-/g, "+").replace(/_/g, "/");
  const pad = b64.length % 4 === 0 ? "" : "=".repeat(4 - (b64.length % 4));
  return decodeBase64(b64 + pad);
}

/**
 * Layer 4 End-to-End Hardware Chain Verifier:
 * Verifies a live `GET https://api.hinkal.io/attestation?nonce=<uuid>` response (GCP Confidential
 * Space RS256 AMD SEV JWT) and cross-binds `submods.container.image_digest` 1/1 against the
 * offline Sigstore-verified `digest.txt` image digest.
 */
export async function verifyLiveEnclaveAttestationResponse(args: {
  payload: LiveAttestationApiPayload;
  expectedNonce: string;
  expectedSigstoreImageDigest: string;
  pinnedSnapshotImageDigest?: string;
  nowSec?: number;
  jwks?: readonly PinnedRsaJwk[];
}): Promise<LiveEnclaveAttestationResult> {
  const nowSec = args.nowSec ?? Math.floor(Date.now() / 1000);
  const jwks = args.jwks ?? PINNED_GCP_CONFIDENTIAL_SPACE_JWKS;
  const problems: string[] = [];
  const checks: LiveEnclaveAttestationResult["checks"] = {
    jwtParsed: false,
    issuerOk: false,
    hwmodelOk: false,
    secbootOk: false,
    dbgstatOk: false,
    nonceMatched: false,
    notExpired: false,
    rs256SignatureOk: false,
    imageDigestMatchedSigstore: false,
    verificationKeyBoundToAud: null,
  };

  const result: LiveEnclaveAttestationResult = {
    ok: false,
    issuer: null,
    kid: null,
    hwmodel: null,
    hwmodelNote: null,
    secboot: null,
    dbgstat: null,
    eatNonce: null,
    jwtImageDigest: null,
    apiImageDigest: typeof args.payload?.imageDigest === "string" ? args.payload.imageDigest : null,
    imageReference: null,
    verificationPublicKey:
      typeof args.payload?.verificationPublicKey === "string" && args.payload.verificationPublicKey.trim().length > 0
        ? args.payload.verificationPublicKey.trim()
        : null,
    issuedAtUtc: null,
    expiresAtUtc: null,
    rotatedFromPinnedSnapshot: false,
    rs256Status: "WEBCRYPTO_UNAVAILABLE",
    checks,
    problems,
  };

  const rawJwt = typeof args.payload?.jwt === "string" ? args.payload.jwt.trim() : "";
  const parts = rawJwt.split(".");
  if (parts.length !== 3) {
    problems.push("Attestation response missing valid 3-segment RS256 JWT");
    return result;
  }

  let header: Record<string, unknown>;
  let body: Record<string, unknown>;
  let sigBytes: Uint8Array;
  try {
    header = parseSafeJson(bytesToUtf8(decodeBase64Url(parts[0]!)), 32 * 1024) as Record<string, unknown>;
    body = parseSafeJson(bytesToUtf8(decodeBase64Url(parts[1]!)), 128 * 1024) as Record<string, unknown>;
    sigBytes = decodeBase64Url(parts[2]!);
    checks.jwtParsed = true;
  } catch (e) {
    problems.push(`Failed to decode attestation JWT: ${(e as Error).message}`);
    return result;
  }

  result.kid = typeof header.kid === "string" ? header.kid : null;
  result.issuer = typeof body.iss === "string" ? body.iss : null;
  result.hwmodel = typeof body.hwmodel === "string" ? body.hwmodel : null;
  result.secboot = typeof body.secboot === "boolean" ? body.secboot : null;
  result.dbgstat = typeof body.dbgstat === "string" ? body.dbgstat : null;
  const rawEatNonce = body.eat_nonce;
  result.eatNonce =
    typeof rawEatNonce === "string"
      ? rawEatNonce
      : Array.isArray(rawEatNonce) && typeof rawEatNonce[0] === "string"
        ? rawEatNonce[0]
        : null;

  const container = (body.submods as Record<string, unknown> | undefined)?.container as Record<string, unknown> | undefined;
  result.jwtImageDigest = typeof container?.image_digest === "string" ? container.image_digest : null;
  result.imageReference = typeof container?.image_reference === "string" ? container.image_reference : null;

  const iat = typeof body.iat === "number" ? body.iat : NaN;
  const exp = typeof body.exp === "number" ? body.exp : NaN;
  if (Number.isFinite(iat)) result.issuedAtUtc = new Date(iat * 1000).toISOString();
  if (Number.isFinite(exp)) result.expiresAtUtc = new Date(exp * 1000).toISOString();

  checks.issuerOk = result.issuer === GCP_CONFIDENTIAL_SPACE_ISSUER;
  if (!checks.issuerOk) problems.push(`Unexpected JWT issuer: ${result.issuer ?? "missing"}`);

  if (result.hwmodel === "GCP_AMD_SEV" || result.hwmodel === "GCP_AMD_SEV_SNP") {
    checks.hwmodelOk = true;
    result.hwmodelNote =
      result.hwmodel === "GCP_AMD_SEV"
        ? "GCP Confidential Space currently emits hwmodel=\"GCP_AMD_SEV\" in production tokens (valid AMD SEV TEE)."
        : "AMD SEV-SNP hardware attestation claim confirmed.";
  } else {
    problems.push(`Unexpected hardware TEE model: ${result.hwmodel ?? "missing"}`);
  }

  checks.secbootOk = result.secboot === true;
  if (!checks.secbootOk) problems.push("Confidential VM secure boot (secboot) is not true");

  checks.dbgstatOk = result.dbgstat === "disabled-since-boot";
  if (!checks.dbgstatOk) problems.push(`Unexpected debug state: ${result.dbgstat ?? "missing"}`);

  checks.nonceMatched = Boolean(args.expectedNonce) && result.eatNonce === args.expectedNonce;
  if (!checks.nonceMatched) {
    problems.push(`Replay-protection nonce mismatch: expected "${args.expectedNonce}", got "${result.eatNonce ?? "missing"}"`);
  }

  checks.notExpired = Number.isFinite(exp) && exp > nowSec;
  if (!checks.notExpired) problems.push("Attestation JWT is expired or missing exp claim");

  const expectedDigest = args.expectedSigstoreImageDigest.trim().toLowerCase();
  const jwtDigest = (result.jwtImageDigest ?? "").trim().toLowerCase();
  const apiDigest = (result.apiImageDigest ?? jwtDigest).trim().toLowerCase();
  checks.imageDigestMatchedSigstore =
    expectedDigest.startsWith("sha256:") && jwtDigest === expectedDigest && apiDigest === expectedDigest;
  if (!checks.imageDigestMatchedSigstore) {
    problems.push(
      `Live enclave container imageDigest (${result.jwtImageDigest ?? "missing"}) does not match Sigstore digest.txt (${args.expectedSigstoreImageDigest})`,
    );
  }
  if (args.pinnedSnapshotImageDigest && jwtDigest) {
    result.rotatedFromPinnedSnapshot = jwtDigest !== args.pinnedSnapshotImageDigest.trim().toLowerCase();
  }

  // Verify JWT `aud` binds `verificationPublicKey` whenever the endpoint returns one
  if (result.verificationPublicKey) {
    const rawAud = body.aud;
    const audList = Array.isArray(rawAud) ? rawAud : typeof rawAud === "string" ? [rawAud] : [];
    const audMatched = audList.some(
      (entry) => typeof entry === "string" && entry.trim() === result.verificationPublicKey,
    );
    checks.verificationKeyBoundToAud = audMatched;
    if (!audMatched) {
      problems.push("JWT aud claim does not match API verificationPublicKey");
    }
  }

  // RS256 Cryptographic Signature Check via WebCrypto against Pinned Google Confidential Space JWKS
  const alg = typeof header.alg === "string" ? header.alg : "";
  const subtle = globalThis.crypto?.subtle;
  if (alg !== "RS256") {
    result.rs256Status = "INVALID_SIGNATURE";
    problems.push(`Unsupported JWT signing algorithm: ${alg || "missing"} (expected RS256)`);
  } else if (!subtle) {
    result.rs256Status = "WEBCRYPTO_UNAVAILABLE";
    problems.push("WebCrypto SubtleCrypto unavailable for RS256 signature verification");
  } else {
    const matchedKey = jwks.find((k) => k.kid === result.kid);
    if (!matchedKey) {
      result.rs256Status = "KEY_ROTATED_UNPINNED";
      problems.push(
        `Google Confidential Space rotated signing key (kid ${result.kid ?? "missing"} not in pinned 2026-12-30 JWKS snapshot; refresh from ${GCP_CONFIDENTIAL_SPACE_JWKS_URI})`,
      );
    } else {
      try {
        const cryptoKey = await subtle.importKey(
          "jwk",
          { kty: matchedKey.kty, n: matchedKey.n, e: matchedKey.e, alg: "RS256", ext: true },
          { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
          false,
          ["verify"],
        );
        const rawSigning = toUtf8Bytes(`${parts[0]!}.${parts[1]!}`);
        const signingInput = new Uint8Array(new ArrayBuffer(rawSigning.length));
        signingInput.set(rawSigning);
        const sigCopy = new Uint8Array(new ArrayBuffer(sigBytes.length));
        sigCopy.set(sigBytes);
        const valid = await subtle.verify({ name: "RSASSA-PKCS1-v1_5" }, cryptoKey, sigCopy, signingInput);
        if (valid) {
          checks.rs256SignatureOk = true;
          result.rs256Status = "VERIFIED_WEBCRYPTO";
        } else {
          result.rs256Status = "INVALID_SIGNATURE";
          problems.push("GCP Confidential Space RS256 JWT signature verification FAILED");
        }
      } catch (e) {
        result.rs256Status = "INVALID_SIGNATURE";
        problems.push(`WebCrypto RS256 verification error: ${(e as Error).message}`);
      }
    }
  }

  result.ok =
    problems.length === 0 &&
    checks.jwtParsed &&
    checks.issuerOk &&
    checks.hwmodelOk &&
    checks.secbootOk &&
    checks.dbgstatOk &&
    checks.nonceMatched &&
    checks.notExpired &&
    checks.rs256SignatureOk &&
    checks.imageDigestMatchedSigstore &&
    checks.verificationKeyBoundToAud !== false;
  return result;
}
