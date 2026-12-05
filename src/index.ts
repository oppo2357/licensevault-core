/**
 * licensevault-core (MIT) — Zero-Dependency TypeScript Offline Ed25519 License & Signed CRL Core.
 * Issues tamper-proof `LV1.<payload>.<sig>` offline license tokens and monotonic Ed25519-signed
 * revocation lists (`CRL`) verified completely offline with Node 20+ `node:crypto`.
 */
import * as crypto from "node:crypto";

export interface LicenseClaims {
  licenseId: string;
  productId: string;
  tier: string;
  customerEmail: string;
  maxSeats: number;
  issuedAtSec: number;
  expiresAtSec: number | null;
  kid: string;
}

export interface SignedCrl {
  version: number; // Strictly monotonic revision
  generatedAtSec: number;
  kid: string;
  revokedIds: string[];
  signature: string;
}

function b64url(buf: Buffer): string {
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function b64urlDecode(str: string): Buffer | null {
  if (!/^[A-Za-z0-9_-]+$/.test(str)) return null;
  return Buffer.from(str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (str.length % 4)) % 4), "base64");
}

function canonicalJson(obj: Record<string, unknown>): string {
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${JSON.stringify(obj[k])}`).join(",")}}`;
}

export function signOfflineLicense(claims: LicenseClaims, privateKey: crypto.KeyObject): string {
  const payloadB64 = b64url(Buffer.from(canonicalJson(claims as unknown as Record<string, unknown>), "utf8"));
  const sig = crypto.sign(null, Buffer.from(`LV1.${payloadB64}`, "ascii"), privateKey);
  return `LV1.${payloadB64}.${b64url(sig)}`;
}

export function signRevocationList(
  input: Omit<SignedCrl, "signature">,
  privateKey: crypto.KeyObject
): SignedCrl {
  const sorted = { ...input, revokedIds: [...input.revokedIds].sort() };
  const sig = crypto.sign(null, Buffer.from(canonicalJson(sorted as unknown as Record<string, unknown>), "utf8"), privateKey);
  return { ...sorted, signature: b64url(sig) };
}

export function verifyRevocationList(crl: SignedCrl, publicKey: crypto.KeyObject): boolean {
  const { signature, ...unsigned } = crl;
  const sigBuf = b64urlDecode(signature);
  if (!sigBuf || sigBuf.length !== 64) return false;
  return crypto.verify(null, Buffer.from(canonicalJson(unsigned as unknown as Record<string, unknown>), "utf8"), publicKey, sigBuf);
}

export function verifyOfflineLicense(
  token: string,
  opts: {
    publicKeysByKid: Record<string, crypto.KeyObject>;
    crl?: SignedCrl;
    nowSec?: number;
  }
): { valid: boolean; claims?: LicenseClaims; reason?: string } {
  const parts = token.trim().split(".");
  if (parts.length !== 3 || parts[0] !== "LV1") return { valid: false, reason: "malformed_token" };
  const payloadBuf = b64urlDecode(parts[1]!);
  const sigBuf = b64urlDecode(parts[2]!);
  if (!payloadBuf || !sigBuf || sigBuf.length !== 64) return { valid: false, reason: "invalid_encoding" };

  let claims: LicenseClaims;
  try {
    claims = JSON.parse(payloadBuf.toString("utf8")) as LicenseClaims;
  } catch {
    return { valid: false, reason: "invalid_json" };
  }
  const pub = Object.prototype.hasOwnProperty.call(opts.publicKeysByKid, claims.kid) ? opts.publicKeysByKid[claims.kid] : undefined;
  if (!pub) return { valid: false, reason: `unknown_kid:${claims.kid}` };
  if (!crypto.verify(null, Buffer.from(`LV1.${parts[1]}`, "ascii"), pub, sigBuf)) {
    return { valid: false, reason: "invalid_signature" };
  }
  const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);
  if (claims.expiresAtSec !== null && nowSec >= claims.expiresAtSec) {
    return { valid: false, reason: "license_expired" };
  }
  if (opts.crl) {
    const crlPub = Object.prototype.hasOwnProperty.call(opts.publicKeysByKid, opts.crl.kid) ? opts.publicKeysByKid[opts.crl.kid] : undefined;
    if (!crlPub || !verifyRevocationList(opts.crl, crlPub)) {
      return { valid: false, reason: "invalid_crl_signature" };
    }
    if (opts.crl.revokedIds.includes(claims.licenseId)) {
      return { valid: false, reason: "license_revoked" };
    }
  }
  return { valid: true, claims };
}
