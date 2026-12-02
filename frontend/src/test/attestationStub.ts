// Test-only: a fetch stub that serves an attestation bundle and key set from
// the shared vectors (fixtures/attestation/bundles.json) and mints the token
// for the nonce it is asked about, plus the refusal cases each verifying
// caller must stop at. Used by the attestation and research-query tests.

import fixture from "../../../fixtures/attestation/bundles.json";
import type { AttestationTrust } from "../config/attestation";
import { claimsFor, testIssuer } from "./attestationTokens";

type Vector = (typeof fixture.bundles)["bound"];
const { bound, other, loosened } = fixture.bundles;

export const API = "https://api.test";
export const JWKS_URL = "https://issuer.test/jwks";
export const DIGEST = fixture.simulator.image_digest;
export const trust: AttestationTrust = {
  issuer: "https://issuer.test",
  jwksUrl: JWKS_URL,
  imageDigests: [DIGEST],
  release: true,
};

export const fromB64url = (s: string) =>
  Uint8Array.from(atob(s.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));
export const nowSecs = () => Math.floor(Date.now() / 1000);

export interface StubOptions {
  /** Vector whose bundle is served (default bound). */
  bundle?: Vector;
  /** Vector the token's claims are built from (default: the bundle's). */
  claims?: Vector;
  claimOverrides?: Record<string, unknown>;
  /** Replaces the challenge the token carries. */
  tokenChallenge?: Uint8Array;
  /** The token's signer; the served key set is `served`'s (default: same). */
  signer?: Awaited<ReturnType<typeof testIssuer>>;
  served?: Awaited<ReturnType<typeof testIssuer>>;
  bundleResponse?: () => Response | Promise<Response>;
  /** Holds the first bundle request until this resolves. */
  holdFirst?: Promise<void>;
  jwksResponse?: () => Response;
}

export interface Call {
  url: string;
  init: RequestInit | undefined;
}

export async function stub(options: StubOptions = {}) {
  const issuer = await testIssuer();
  const signer = options.signer ?? issuer;
  const served = options.served ?? issuer;
  const calls: Call[] = [];
  const mintedExp: number[] = [];
  let bundleRequests = 0;
  const fetchStub = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    calls.push({ url, init });
    if (url === JWKS_URL) return options.jwksResponse?.() ?? new Response(served.jwks);
    if (!url.startsWith(`${API}/api/v1/attestation?nonce=`)) return new Response("", { status: 404 });
    if (options.bundleResponse) return options.bundleResponse();
    bundleRequests += 1;
    if (bundleRequests === 1) await options.holdFirst;
    const challenge = fromB64url(new URL(url).searchParams.get("nonce")!);
    const vector = options.bundle ?? bound;
    const claims = claimsFor(
      options.claims ?? vector,
      options.tokenChallenge ?? challenge,
      nowSecs(),
      options.claimOverrides,
    );
    mintedExp.push(claims.exp as number);
    const token = await signer.mint(claims);
    return new Response(JSON.stringify({ ...vector.bundle, token }));
  }) as typeof fetch;
  return { calls, mintedExp, fetch: fetchStub };
}

export const refusals: [string, StubOptions | (() => Promise<StubOptions>), string][] = [
  ["image digest not allowed", {}, "check 3"],
  ["debug image", { claimOverrides: { dbgstat: "enabled" } }, "check 2"],
  ["wrong hardware", { claimOverrides: { hwmodel: "GCP_AMD_SEV" } }, "check 2"],
  ["Secure Boot off", { claimOverrides: { secboot: false } }, "check 2"],
  [
    "signature by another key, same kid",
    async () => ({ signer: await testIssuer() }),
    "check 1",
  ],
  [
    "two hours old",
    { claimOverrides: { iat: nowSecs() - 7200, nbf: nowSecs() - 7200, exp: nowSecs() - 6600 } },
    "check 1",
  ],
  ["another challenge", { tokenChallenge: new Uint8Array(32) }, "check 4"],
  ["other's binding nonce with bound's keys", { claims: other }, "check 5 (binding)"],
  ["loosened", { bundle: loosened }, "check 5 (configuration)"],
];

/** The trust a refusal case is checked under: the image digest case drops
 *  the vector's digest from the allowed list. */
export function refusalTrust(name: string): AttestationTrust {
  return name === "image digest not allowed" ? { ...trust, imageDigests: ["sha256:00"] } : trust;
}
