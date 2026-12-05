import * as assert from "node:assert/strict";
import * as crypto from "node:crypto";
import { test } from "node:test";
import { signOfflineLicense, signRevocationList, verifyOfflineLicense } from "../index.js";

test("licensevault-core signs & verifies offline LV1 Ed25519 licenses and monotonic signed CRLs", () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const now = 1_765_000_000;
  const tok = signOfflineLicense(
    { licenseId: "lic_1", productId: "app", tier: "pro", customerEmail: "a@b.com", maxSeats: 3, issuedAtSec: now, expiresAtSec: now + 3600, kid: "k1" },
    privateKey
  );
  assert.equal(verifyOfflineLicense(tok, { publicKeysByKid: { k1: publicKey }, nowSec: now }).valid, true);
  assert.equal(verifyOfflineLicense(tok, { publicKeysByKid: { k1: publicKey }, nowSec: now + 3600 }).valid, false);
  const crl = signRevocationList({ version: 1, generatedAtSec: now, kid: "k1", revokedIds: ["lic_1"] }, privateKey);
  assert.equal(verifyOfflineLicense(tok, { publicKeysByKid: { k1: publicKey }, crl, nowSec: now }).reason, "license_revoked");
});
