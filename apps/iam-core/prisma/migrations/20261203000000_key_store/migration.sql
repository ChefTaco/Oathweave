-- Key store: named Ed25519 signing keys with versions. Private keys are stored only sealed
-- under a key-encryption key that is configured outside this database (IAM_KEY_STORE_KEK_FILE).
CREATE TABLE "signing_keys" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "name" TEXT NOT NULL,
    "algorithm" TEXT NOT NULL DEFAULT 'Ed25519',
    "description" TEXT,
    "status" TEXT NOT NULL DEFAULT 'active',
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL,
    "disabledAt" DATETIME
);
CREATE UNIQUE INDEX "signing_keys_name_key" ON "signing_keys"("name");
CREATE TABLE "signing_key_versions" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "keyId" TEXT NOT NULL,
    "version" INTEGER NOT NULL,
    "publicKeyJwk" TEXT NOT NULL,
    "fingerprint" TEXT NOT NULL,
    "sealedPrivateKey" TEXT,
    "kekId" TEXT NOT NULL,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "retiredAt" DATETIME,
    CONSTRAINT "signing_key_versions_keyId_fkey" FOREIGN KEY ("keyId") REFERENCES "signing_keys" ("id") ON DELETE RESTRICT ON UPDATE CASCADE
);
CREATE UNIQUE INDEX "signing_key_versions_fingerprint_key" ON "signing_key_versions"("fingerprint");
CREATE UNIQUE INDEX "signing_key_versions_keyId_version_key" ON "signing_key_versions"("keyId", "version");
-- The built-in roles that read every other resource may list keys and their public keys
-- (iam:keys:read). System roles cannot be edited through the API, so an existing installation
-- gets the permission here; a fresh one gets it from the seed. Each role is changed once.
UPDATE "roles"
SET "permissions" = json_insert("permissions", '$[#]', 'iam:keys:read')
WHERE "isSystem" = 1
  AND "name" IN ('SUPER_ADMIN', 'IAM_ADMIN', 'OPERATOR')
  AND json_valid("permissions")
  AND json_type("permissions") = 'array'
  AND NOT EXISTS (SELECT 1 FROM json_each("roles"."permissions") WHERE "value" = 'iam:keys:read');
