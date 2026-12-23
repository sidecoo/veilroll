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
/** Exact Hinkal enclave production workflow URI + ref (rejects arbitrary branches/PRs by default). */
export const DEFAULT_HINKAL_WORKFLOW_PREFIX =
  "https://github.com/Hinkal-Protocol/Hinkal-Protocol/.github/workflows/enclaveApiGcp.yaml@refs/heads/production-api-v1";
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
 * (`production/digest.txt` and `production/bundle.json`, deployed 2026-12-16T17:19:45Z / repo updated 2026-12-21).
 */
export const OFFICIAL_HINKAL_ENCLAVE_SNAPSHOT = {
  sourceRepo: "https://github.com/Hinkal-Protocol/Hinkal-API-Enclave",
  capturedDate: "2026-12-23",
  digestTxt:
    "sha256:d4ed869efecb61c83424cb0c62fdd1d6b1ea07eec76f2c1cabf13f8b7f5071dd\n5f83578d1651ca586882b5f3dd59c872ade8b185\n",
  bundleJson:
    '{"base64Signature":"MEUCIDxHAokwOl9DXQdP/36YX0vTn6khZ/aaBG/ecZM0+34qAiEApQVnobvOeHqRTNeR/Q06mhEpC83aJYBZPQLA5Xjvf9w=","cert":"LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUhvVENDQnlpZ0F3SUJBZ0lVWlNJTktoT0ljOS9ObXMxTWZHWmwzejEyOHp3d0NnWUlLb1pJemowRUF3TXcKTnpFVk1CTUdBMVVFQ2hNTWMybG5jM1J2Y21VdVpHVjJNUjR3SEFZRFZRUURFeFZ6YVdkemRHOXlaUzFwYm5SbApjbTFsWkdsaGRHVXdIaGNOTWpZeE1qRTJNVGN4T1RRMVdoY05Nall4TWpFMk1UY3lPVFExV2pBQU1Ga3dFd1lICktvWkl6ajBDQVFZSUtvWkl6ajBEQVFjRFFnQUVpZXV1NmZUV0s5N2I4QjNmTnM3RGJTdTEydjhpTjEwQm9sdkIKc04xYURLdnhWcExuSVRiQ0tVajdXYXh6Q0ZvMXNhcGhyRm12ZThFNThDTXY0NnJwVmFPQ0JrY3dnZ1pETUE0RwpBMVVkRHdFQi93UUVBd0lIZ0RBVEJnTlZIU1VFRERBS0JnZ3JCZ0VGQlFjREF6QWZCZ05WSFNNRUdEQVdnQlRmCjArblBWaVFSbHZtbzJPa29WYUxHTGhoa1B6Q0JnZ1lEVlIwUkFRSC9CSGd3ZG9aMGFIUjBjSE02THk5bmFYUm8KZFdJdVkyOXRMMGhwYm10aGJDMVFjbTkwYjJOdmJDOUlhVzVyWVd3dFVISnZkRzlqYjJ3dkxtZHBkR2gxWWk5MwpiM0pyWm14dmQzTXZaVzVqYkdGMlpVRndhVWRqY0M1NVlXMXNRSEpsWm5NdmFHVmhaSE12Y0hKdlpIVmpkR2x2CmJpMWhjR2t0ZGpFd09RWUtLd1lCQkFHRHZ6QUJBUVFyYUhSMGNITTZMeTkwYjJ0bGJpNWhZM1JwYjI1ekxtZHAKZEdoMVluVnpaWEpqYjI1MFpXNTBMbU52YlRBU0Jnb3JCZ0VFQVlPL01BRUNCQVJ3ZFhOb01EWUdDaXNHQVFRQgpnNzh3QVFNRUtEVm1PRE0xTnpoa01UWTFNV05oTlRnMk9EZ3lZalZtTTJSa05UbGpPRGN5WVdSbE9HSXhPRFV3CkpBWUtLd1lCQkFHRHZ6QUJCQVFXUkdWd2JHOTVJRVZ1WTJ4aGRtVXRRVkJKSUVkRFVEQXRCZ29yQmdFRUFZTy8KTUFFRkJCOUlhVzVyWVd3dFVISnZkRzlqYjJ3dlNHbHVhMkZzTFZCeWIzUnZZMjlzTUNvR0Npc0dBUVFCZzc4dwpBUVlFSEhKbFpuTXZhR1ZoWkhNdmNISnZaSFZqZEdsdmJpMWhjR2t0ZGpFd093WUtLd1lCQkFHRHZ6QUJDQVF0CkRDdG9kSFJ3Y3pvdkwzUnZhMlZ1TG1GamRHbHZibk11WjJsMGFIVmlkWE5sY21OdmJuUmxiblF1WTI5dE1JR0UKQmdvckJnRUVBWU8vTUFFSkJIWU1kR2gwZEhCek9pOHZaMmwwYUhWaUxtTnZiUzlJYVc1cllXd3RVSEp2ZEc5agpiMnd2U0dsdWEyRnNMVkJ5YjNSdlkyOXNMeTVuYVhSb2RXSXZkMjl5YTJac2IzZHpMMlZ1WTJ4aGRtVkJjR2xIClkzQXVlV0Z0YkVCeVpXWnpMMmhsWVdSekwzQnliMlIxWTNScGIyNHRZWEJwTFhZeE1EZ0dDaXNHQVFRQmc3OHcKQVFvRUtnd29OV1k0TXpVM09HUXhOalV4WTJFMU9EWTRPREppTldZelpHUTFPV000TnpKaFpHVTRZakU0TlRBZApCZ29yQmdFRUFZTy9NQUVMQkE4TURXZHBkR2gxWWkxb2IzTjBaV1F3UWdZS0t3WUJCQUdEdnpBQkRBUTBEREpvCmRIUndjem92TDJkcGRHaDFZaTVqYjIwdlNHbHVhMkZzTFZCeWIzUnZZMjlzTDBocGJtdGhiQzFRY205MGIyTnYKYkRBNEJnb3JCZ0VFQVlPL01BRU5CQ29NS0RWbU9ETTFOemhrTVRZMU1XTmhOVGcyT0RneVlqVm1NMlJrTlRsagpPRGN5WVdSbE9HSXhPRFV3TEFZS0t3WUJCQUdEdnpBQkRnUWVEQnh5WldaekwyaGxZV1J6TDNCeWIyUjFZM1JwCmIyNHRZWEJwTFhZeE1Ca0dDaXNHQVFRQmc3OHdBUThFQ3d3Sk5UY3hOVEEyTmpVeU1ESUdDaXNHQVFRQmc3OHcKQVJBRUpBd2lhSFIwY0hNNkx5OW5hWFJvZFdJdVkyOXRMMGhwYm10aGJDMVFjbTkwYjJOdmJEQVpCZ29yQmdFRQpBWU8vTUFFUkJBc01DVEV3TVRJd05qVTJOekNCaEFZS0t3WUJCQUdEdnpBQkVnUjJESFJvZEhSd2N6b3ZMMmRwCmRHaDFZaTVqYjIwdlNHbHVhMkZzTFZCeWIzUnZZMjlzTDBocGJtdGhiQzFRY205MGIyTnZiQzh1WjJsMGFIVmkKTDNkdmNtdG1iRzkzY3k5bGJtTnNZWFpsUVhCcFIyTndMbmxoYld4QWNtVm1jeTlvWldGa2N5OXdjbTlrZFdOMAphVzl1TFdGd2FTMTJNVEE0QmdvckJnRUVBWU8vTUFFVEJDb01LRFZtT0RNMU56aGtNVFkxTVdOaE5UZzJPRGd5CllqVm1NMlJrTlRsak9EY3lZV1JsT0dJeE9EVXdGQVlLS3dZQkJBR0R2ekFCRkFRR0RBUndkWE5vTUdZR0Npc0cKQVFRQmc3OHdBUlVFV0F4V2FIUjBjSE02THk5bmFYUm9kV0l1WTI5dEwwaHBibXRoYkMxUWNtOTBiMk52YkM5SQphVzVyWVd3dFVISnZkRzlqYjJ3dllXTjBhVzl1Y3k5eWRXNXpMelE1T0RVMU9UYzROVFF6TDJGMGRHVnRjSFJ6Ckx6RXdGd1lLS3dZQkJBR0R2ekFCRmdRSkRBZHdjbWwyWVhSbE1GVUdDaXNHQVFRQmc3OHdBUmdFUnd4RmNtVncKYnpwSWFXNXJZV3d0VUhKdmRHOWpiMnd2U0dsdWEyRnNMVkJ5YjNSdlkyOXNPbkpsWmpweVpXWnpMMmhsWVdSegpMM0J5YjJSMVkzUnBiMjR0WVhCcExYWXhNSUdMQmdvckJnRUVBZFo1QWdRQ0JIMEVld0I1QUhjQTNUMHdhc2JICkVUSmpHUjRjbVdjM0FxSktYcmplUEszL2g0cHlnQzhwN280QUFBR2lmOTRDZmdBQUJBTUFTREJHQWlFQXE5TW4KUkkyMktyd3lxM1IrTkk3TmpuUExmRWNBaWpXYkMraVlGVWlJdmk0Q0lRQ1JIYVM5R1VjMUQ1K1B5dkZUVWFReApCdVRDTzdKcWZoQXNZdHEwSDFISndEQUtCZ2dxaGtqT1BRUURBd05uQURCa0FqQVZEMi91VEFFbzVrWTdzQTl1ClhCSFE2TFB1TVdsNWlPcENwTWQyUWlQTmZ1OURHLzRsb3dHRE9yWkRlN2xoYyswQ01BNlBydHl2aWRqb0t2SGEKRG45dlNsczgyR2VtUkdYN3l5aW9haXFISFdUSVFGM1RtODRQUmtTZ1I0MVZaSGc1dUE9PQotLS0tLUVORCBDRVJUSUZJQ0FURS0tLS0tCg==","rekorBundle":{"SignedEntryTimestamp":"MEUCIQDg9JQ5rk72tGYSwe9UTZz67bxmykO4w3ZnqigI+j339wIgTH3+pOsW/gumVWNutGSicFcyOKQTUg0Jo7akNeCjoBw=","Payload":{"body":"eyJhcGlWZXJzaW9uIjoiMC4wLjEiLCJraW5kIjoiaGFzaGVkcmVrb3JkIiwic3BlYyI6eyJkYXRhIjp7Imhhc2giOnsiYWxnb3JpdGhtIjoic2hhMjU2IiwidmFsdWUiOiI0MjQxMzRkNTc4YjZlMzkxMjM0NWE1ODBmM2E2OGQwYmI4OGFiYTRhYTFkNDZhMTllMDUzYTU5M2MzNjY4MDFiIn19LCJzaWduYXR1cmUiOnsiY29udGVudCI6Ik1FVUNJRHhIQW9rd09sOURYUWRQLzM2WVgwdlRuNmtoWi9hYUJHL2VjWk0wKzM0cUFpRUFwUVZub2J2T2VIcVJUTmVSL1EwNm1oRXBDODNhSllCWlBRTEE1WGp2Zjl3PSIsInB1YmxpY0tleSI6eyJjb250ZW50IjoiTFMwdExTMUNSVWRKVGlCRFJWSlVTVVpKUTBGVVJTMHRMUzB0Q2sxSlNVaHZWRU5EUW5scFowRjNTVUpCWjBsVldsTkpUa3RvVDBsak9TOU9iWE14VFdaSFdtd3plakV5T0hwM2QwTm5XVWxMYjFwSmVtb3dSVUYzVFhjS1RucEZWazFDVFVkQk1WVkZRMmhOVFdNeWJHNWpNMUoyWTIxVmRWcEhWakpOVWpSM1NFRlpSRlpSVVVSRmVGWjZZVmRrZW1SSE9YbGFVekZ3WW01U2JBcGpiVEZzV2tkc2FHUkhWWGRJYUdOT1RXcFplRTFxUlRKTlZHTjRUMVJSTVZkb1kwNU5hbGw0VFdwRk1rMVVZM2xQVkZFeFYycEJRVTFHYTNkRmQxbElDa3R2V2tsNmFqQkRRVkZaU1V0dldrbDZhakJFUVZGalJGRm5RVVZwWlhWMU5tWlVWMHM1TjJJNFFqTm1Ubk0zUkdKVGRURXlkamhwVGpFd1FtOXNka0lLYzA0eFlVUkxkbmhXY0V4dVNWUmlRMHRWYWpkWFlYaDZRMFp2TVhOaGNHaHlSbTEyWlRoRk5UaERUWFkwTm5Kd1ZtRlBRMEpyWTNkbloxcEVUVUUwUndwQk1WVmtSSGRGUWk5M1VVVkJkMGxJWjBSQlZFSm5UbFpJVTFWRlJFUkJTMEpuWjNKQ1owVkdRbEZqUkVGNlFXWkNaMDVXU0ZOTlJVZEVRVmRuUWxSbUNqQXJibEJXYVZGU2JIWnRiekpQYTI5V1lVeEhUR2hvYTFCNlEwSm5aMWxFVmxJd1VrRlJTQzlDU0dkM1pHOWFNR0ZJVWpCalNFMDJUSGs1Ym1GWVVtOEtaRmRKZFZreU9YUk1NR2h3WW0xMGFHSkRNVkZqYlRrd1lqSk9kbUpET1VsaFZ6VnlXVmQzZEZWSVNuWmtSemxxWWpKM2RreHRaSEJrUjJneFdXazVNd3BpTTBweVdtMTRkbVF6VFhaYVZ6VnFZa2RHTWxwVlJuZGhWV1JxWTBNMU5WbFhNWE5SU0Vwc1dtNU5kbUZIVm1oYVNFMTJZMGhLZGxwSVZtcGtSMngyQ21KcE1XaGpSMnQwWkdwRmQwOVJXVXRMZDFsQ1FrRkhSSFo2UVVKQlVWRnlZVWhTTUdOSVRUWk1lVGt3WWpKMGJHSnBOV2haTTFKd1lqSTFla3h0WkhBS1pFZG9NVmx1Vm5wYVdFcHFZakkxTUZwWE5UQk1iVTUyWWxSQlUwSm5iM0pDWjBWRlFWbFBMMDFCUlVOQ1FWSjNaRmhPYjAxRVdVZERhWE5IUVZGUlFncG5OemgzUVZGTlJVdEVWbTFQUkUweFRucG9hMDFVV1RGTlYwNW9UbFJuTWs5RVozbFphbFp0VFRKU2EwNVViR3BQUkdONVdWZFNiRTlIU1hoUFJGVjNDa3BCV1V0TGQxbENRa0ZIUkhaNlFVSkNRVkZYVWtkV2QySkhPVFZKUlZaMVdUSjRhR1J0VlhSUlZrSktTVVZrUkZWRVFYUkNaMjl5UW1kRlJVRlpUeThLVFVGRlJrSkNPVWxoVnpWeVdWZDNkRlZJU25aa1J6bHFZakozZGxOSGJIVmhNa1p6VEZaQ2VXSXpVblpaTWpselRVTnZSME5wYzBkQlVWRkNaemM0ZHdwQlVWbEZTRWhLYkZwdVRYWmhSMVpvV2toTmRtTklTblphU0ZacVpFZHNkbUpwTVdoalIydDBaR3BGZDA5M1dVdExkMWxDUWtGSFJIWjZRVUpEUVZGMENrUkRkRzlrU0ZKM1kzcHZka3d6VW5aaE1sWjFURzFHYW1SSGJIWmliazExV2pKc01HRklWbWxrV0U1c1kyMU9kbUp1VW14aWJsRjFXVEk1ZEUxSlIwVUtRbWR2Y2tKblJVVkJXVTh2VFVGRlNrSklXVTFrUjJnd1pFaENlazlwT0haYU1td3dZVWhXYVV4dFRuWmlVemxKWVZjMWNsbFhkM1JWU0VwMlpFYzVhZ3BpTW5kMlUwZHNkV0V5Um5OTVZrSjVZak5TZGxreU9YTk1lVFZ1WVZoU2IyUlhTWFprTWpsNVlUSmFjMkl6WkhwTU1sWjFXVEo0YUdSdFZrSmpSMnhJQ2xrelFYVmxWMFowWWtWQ2VWcFhXbnBNTW1oc1dWZFNla3d6UW5saU1sSXhXVE5TY0dJeU5IUlpXRUp3VEZoWmVFMUVaMGREYVhOSFFWRlJRbWMzT0hjS1FWRnZSVXRuZDI5T1YxazBUWHBWTTA5SFVYaE9hbFY0V1RKRk1VOUVXVFJQUkVwcFRsZFplbHBIVVRGUFYwMDBUbnBLYUZwSFZUUlpha1UwVGxSQlpBcENaMjl5UW1kRlJVRlpUeTlOUVVWTVFrRTRUVVJYWkhCa1IyZ3hXV2t4YjJJelRqQmFWMUYzVVdkWlMwdDNXVUpDUVVkRWRucEJRa1JCVVRCRVJFcHZDbVJJVW5kamVtOTJUREprY0dSSGFERlphVFZxWWpJd2RsTkhiSFZoTWtaelRGWkNlV0l6VW5aWk1qbHpUREJvY0dKdGRHaGlRekZSWTIwNU1HSXlUbllLWWtSQk5FSm5iM0pDWjBWRlFWbFBMMDFCUlU1Q1EyOU5TMFJXYlU5RVRURk9lbWhyVFZSWk1VMVhUbWhPVkdjeVQwUm5lVmxxVm0xTk1sSnJUbFJzYWdwUFJHTjVXVmRTYkU5SFNYaFBSRlYzVEVGWlMwdDNXVUpDUVVkRWRucEJRa1JuVVdWRVFuaDVXbGRhZWt3eWFHeFpWMUo2VEROQ2VXSXlVakZaTTFKd0NtSXlOSFJaV0VKd1RGaFplRTFDYTBkRGFYTkhRVkZSUW1jM09IZEJVVGhGUTNkM1NrNVVZM2hPVkVFeVRtcFZlVTFFU1VkRGFYTkhRVkZSUW1jM09IY0tRVkpCUlVwQmQybGhTRkl3WTBoTk5reDVPVzVoV0ZKdlpGZEpkVmt5T1hSTU1HaHdZbTEwYUdKRE1WRmpiVGt3WWpKT2RtSkVRVnBDWjI5eVFtZEZSUXBCV1U4dlRVRkZVa0pCYzAxRFZFVjNUVlJKZDA1cVZUSk9la05DYUVGWlMwdDNXVUpDUVVkRWRucEJRa1ZuVWpKRVNGSnZaRWhTZDJONmIzWk1NbVJ3Q21SSGFERlphVFZxWWpJd2RsTkhiSFZoTWtaelRGWkNlV0l6VW5aWk1qbHpUREJvY0dKdGRHaGlRekZSWTIwNU1HSXlUblppUXpoMVdqSnNNR0ZJVm1rS1RETmtkbU50ZEcxaVJ6a3pZM2s1YkdKdFRuTlpXRnBzVVZoQ2NGSXlUbmRNYm14b1lsZDRRV050Vm0xamVUbHZXbGRHYTJONU9YZGpiVGxyWkZkT01BcGhWemwxVEZkR2QyRlRNVEpOVkVFMFFtZHZja0puUlVWQldVOHZUVUZGVkVKRGIwMUxSRlp0VDBSTk1VNTZhR3ROVkZreFRWZE9hRTVVWnpKUFJHZDVDbGxxVm0xTk1sSnJUbFJzYWs5RVkzbFpWMUpzVDBkSmVFOUVWWGRHUVZsTFMzZFpRa0pCUjBSMmVrRkNSa0ZSUjBSQlVuZGtXRTV2VFVkWlIwTnBjMGNLUVZGUlFtYzNPSGRCVWxWRlYwRjRWMkZJVWpCalNFMDJUSGs1Ym1GWVVtOWtWMGwxV1RJNWRFd3dhSEJpYlhSb1lrTXhVV050T1RCaU1rNTJZa001U1FwaFZ6VnlXVmQzZEZWSVNuWmtSemxxWWpKM2RsbFhUakJoVnpsMVkzazVlV1JYTlhwTWVsRTFUMFJWTVU5VVl6Uk9WRkY2VERKR01HUkhWblJqU0ZKNkNreDZSWGRHZDFsTFMzZFpRa0pCUjBSMmVrRkNSbWRSU2tSQlpIZGpiV3d5V1ZoU2JFMUdWVWREYVhOSFFWRlJRbWMzT0hkQlVtZEZVbmQ0Um1OdFZuY0tZbnB3U1dGWE5YSlpWM2QwVlVoS2RtUkhPV3BpTW5kMlUwZHNkV0V5Um5OTVZrSjVZak5TZGxreU9YTlBia3BzV21wd2VWcFhXbnBNTW1oc1dWZFNlZ3BNTTBKNVlqSlNNVmt6VW5CaU1qUjBXVmhDY0V4WVdYaE5TVWRNUW1kdmNrSm5SVVZCWkZvMVFXZFJRMEpJTUVWbGQwSTFRVWhqUVROVU1IZGhjMkpJQ2tWVVNtcEhValJqYlZkak0wRnhTa3RZY21wbFVFc3pMMmcwY0hsblF6aHdOMjgwUVVGQlIybG1PVFJEWm1kQlFVSkJUVUZUUkVKSFFXbEZRWEU1VFc0S1Vra3lNa3R5ZDNseE0xSXJUa2szVG1wdVVFeG1SV05CYVdwWFlrTXJhVmxHVldsSmRtazBRMGxSUTFKSVlWTTVSMVZqTVVRMUsxQjVka1pVVldGUmVBcENkVlJEVHpkS2NXWm9RWE5aZEhFd1NERklTbmRFUVV0Q1oyZHhhR3RxVDFCUlVVUkJkMDV1UVVSQ2EwRnFRVlpFTWk5MVZFRkZielZyV1RkelFUbDFDbGhDU0ZFMlRGQjFUVmRzTldsUGNFTndUV1F5VVdsUVRtWjFPVVJITHpSc2IzZEhSRTl5V2tSbE4yeG9ZeXN3UTAxQk5sQnlkSGwyYVdScWIwdDJTR0VLUkc0NWRsTnNjemd5UjJWdFVrZFlOM2w1YVc5aGFYRklTRmRVU1ZGR00xUnRPRFJRVW10VFoxSTBNVlphU0djMWRVRTlQUW90TFMwdExVVk9SQ0JEUlZKVVNVWkpRMEZVUlMwdExTMHRDZz09In19fX0=","integratedTime":1797441585,"logIndex":4439421211,"logID":"c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d"}}}',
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
  "Cryptographically verified offline against pinned Sigstore keys: (1) Fulcio Intermediate CA ECDSA P-384/SHA-384 signature on the leaf X.509 cert (blocks self-signed certs), (2) Rekor v1 ECDSA P-256/SHA-256 SignedEntryTimestamp over canonical log entry (blocks forged SETs), (3) leaf ECDSA P-256 signature over digest.txt, and (4) exact Hinkal enclaveApiGcp.yaml workflow SAN + GitHub OIDC + commit SHA parity.",
  "Static trust-root caveat: Fulcio Intermediate CA (valid 2022–2031) and Rekor v1 public keys are pinned statically (no live Sigstore TUF root rotation or Certificate Transparency SCT / Rekor Merkle inclusion proof check offline).",
  "Runtime attestation boundary (cannot run inside connect-src 'none' browser): proving the live server at api.hinkal.io currently runs this exact imageDigest requires fetching a fresh GCP Confidential Space RS256 JWT from /attestation?nonce=<uuid>.",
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

      // 3. Exact Hinkal enclaveApiGcp.yaml@refs/heads/production-api-v1 workflow SAN + OID .14 ref + GitHub OIDC + commit SHA check
      const sanMatch = cert.sanUris.some((u) => u === expectedWorkflowPrefix || u.startsWith(expectedWorkflowPrefix));
      const refMatch =
        expectedWorkflowPrefix !== DEFAULT_HINKAL_WORKFLOW_PREFIX ||
        cert.sourceRepositoryRef === DEFAULT_HINKAL_SOURCE_REF;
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
        const dsseSanMatch = cert.sanUris.some((u) => u === expectedWorkflowPrefix || u.startsWith(expectedWorkflowPrefix));
        const dsseRefMatch =
          expectedWorkflowPrefix !== DEFAULT_HINKAL_WORKFLOW_PREFIX ||
          cert.sourceRepositoryRef === DEFAULT_HINKAL_SOURCE_REF;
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
