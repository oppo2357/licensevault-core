import * as crypto from "node:crypto";
import { signOfflineLicense, signRevocationList, verifyOfflineLicense } from "./index.js";

const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
const now = Math.floor(Date.now() / 1000);
const token = signOfflineLicense(
  { licenseId: "lic_demo_001", productId: "cli-pro", tier: "indie", customerEmail: "dev@example.com", maxSeats: 1, issuedAtSec: now, expiresAtSec: now + 86400, kid: "lv-2026-01" },
  privateKey
);
console.log("1. Offline License Token:", token.slice(0, 56) + "...");
console.log("2. Verified Offline:", verifyOfflineLicense(token, { publicKeysByKid: { "lv-2026-01": publicKey }, nowSec: now }).valid);
const crl = signRevocationList({ version: 1, generatedAtSec: now, kid: "lv-2026-01", revokedIds: ["lic_demo_001"] }, privateKey);
console.log("3. After Signed CRL Revocation:", verifyOfflineLicense(token, { publicKeysByKid: { "lv-2026-01": publicKey }, crl, nowSec: now }));
