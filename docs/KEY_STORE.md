# Key store

Oathweave keeps named signing keys for the installation it belongs to. The first user is the
Hive suite controller, which signs the manifest of every backup export with one. This page says
what the key store holds, where its secrets live, and what an operator does with it.

## Design in short

- **Keys.** A key has a name (`hive-backup-example`), the algorithm Ed25519, and versions.
  `rotate` adds a version. Only the newest version signs. Every version's public key and
  fingerprint stay listed, so a signature made before a rotation can still be checked.
- **Private keys.** A private key is generated inside Oathweave and stored in its database only
  sealed: AES-256-GCM under a key derived from the key-encryption key (KEK). No command or API
  route returns a private key. Rotating erases the private key of the version it replaces, and
  disabling erases every private key of the key, so neither can sign again.
- **The key-encryption key.** 32 random bytes, written as 64 hexadecimal characters, in an
  owner-only file that `IAM_KEY_STORE_KEK_FILE` names (or supplied on standard input for one
  CLI call with `--kek-stdin`). It is never stored in the database, printed or logged. **Keep it
  out of every backup that holds the database.** Sealed keys travel with the database; the KEK
  must not, or the backup holds the means to sign as the installation.
- **What is signed.** Never bytes the caller chose freely. `keys sign` takes a SHA-256 digest
  and a context and signs this text, exactly:

  ```text
  oathweave-key-store-signature/v1
  key:NAME
  context:CONTEXT
  sha256:DIGEST
  ```

  Each of the four lines ends with a line feed. A signature made for one context or key name
  does not verify for another.
- **Audit.** `key.created`, `key.rotated`, `key.signed` and `key.disabled` events (category
  `ADMIN`, source `iam-cli`) name the key, its version and fingerprint, and for a signature the
  context and digest. When the event cannot be recorded (Redis unreachable), the change is undone
  and no signature is returned.
- **Who may do what.** Creating, rotating, disabling and signing are commands on the server
  itself, for the operator who can already run its CLI; no API route does them. The API is
  read-only and needs `iam:keys:read`, which the built-in `SUPER_ADMIN`, `IAM_ADMIN` and
  `OPERATOR` roles hold (an existing installation gets it from the migration).

## Commands

Each prints one JSON line. A refusal is `{"error":{"code":"...","message":"..."}}` with exit
status 1.

```bash
oathweave keys list [--name NAME]
oathweave keys create --name NAME [--description TEXT]
oathweave keys rotate --name NAME
oathweave keys disable --name NAME
oathweave keys sign --name NAME --context CONTEXT --digest-sha256 HEX [--create-if-missing] [--rotate-if-sealed]
```

`create`, `rotate` and `sign` need the KEK; `list` and `disable` do not. `--kek-stdin` reads it
from standard input instead of the configured file, which is how the suite controller supplies
it without storing it in the container:

```bash
docker compose exec -T oathweave node dist/cli.js keys sign --kek-stdin \
  --name hive-backup-example --context hive-backup-export-manifest/v1 --digest-sha256 "$digest" < key-store.kek
```

`sign` answers with the detached signature (base64), the key version, the fingerprint and the
public key (JWK and PEM). `--create-if-missing` creates the key on a first signature.
`--rotate-if-sealed` rotates, and says so (`"rotated":true`, with the reason), when the current
private key cannot be opened with the KEK given: the normal case after the database was restored
onto a host that does not have the original KEK file.

Error codes: `KEK_MISSING`, `KEK_INVALID`, `KEY_NOT_FOUND`, `KEY_EXISTS`, `KEY_DISABLED`,
`KEY_SEALED` (the private key does not open with this KEK), `KEY_UNUSABLE`, `AUDIT_FAILED`,
`INVALID_INPUT`.

## Checking a signature without Oathweave

A fingerprint is the SHA-256 of the public key in SubjectPublicKeyInfo DER form. With OpenSSL 3:

```bash
openssl pkey -pubin -in key.pem -outform DER | sha256sum          # the fingerprint
printf 'oathweave-key-store-signature/v1\nkey:%s\ncontext:%s\nsha256:%s\n' "$name" "$context" "$digest" > message
openssl pkeyutl -verify -pubin -inkey key.pem -rawin -in message -sigfile signature.bin
```

Record the public key (or its fingerprint) somewhere the signed material cannot reach when the
key is created or rotated. A public key read from beside the thing it verifies proves nothing.

## API

`GET /api/v1/keys` and `GET /api/v1/keys/{name}` return keys with every version's `fingerprint`,
`publicKeyJwk`, `publicKeyPem`, `createdAt`, `retiredAt` and `signs`. They need a token with
`iam:keys:read`.

## What an operator does

- **Set up (standalone).** `umask 077; openssl rand -hex 32 > /etc/oathweave/key-store.kek`, set
  `IAM_KEY_STORE_KEK_FILE` to that path, and exclude the file from backups of the data directory.
  Under the Hive suite the controller creates and keeps this file itself, outside the backups it
  takes.
- **Upgrade.** One database migration (`20261203000000_key_store`) adds two tables and the
  `iam:keys:read` permission. Nothing else changes until a key is created.
- **Rotate.** `keys rotate --name NAME`, then record the new fingerprint wherever signatures are
  checked. Older signatures keep verifying with the older public keys.
- **Restore onto the same host.** The KEK file is still there, so the restored keys work. A
  version created after the backup was taken is gone from the restored database; verifiers that
  recorded its public key can still check its signatures, and the next rotation takes the next
  free number in the restored database, so identify versions by fingerprint, not number.
- **Restore onto a new host.** The restored database holds sealed keys that the new host cannot
  open. Signing answers `KEY_SEALED` until the original KEK file is put back, or the key is
  rotated (`keys rotate`, or `keys sign --rotate-if-sealed`): the new version is sealed under the
  new host's KEK, and the old public keys stay listed.
- **Suspected compromise.** Rotate, record the new fingerprint, and stop trusting the old one
  where signatures are checked. `keys disable` retires a key name for good.

## Not built

- No API route creates, rotates, disables or signs. A signing route would need the KEK in the
  serving process and a per-key grant (the natural form is a permission `iam:keys:sign:NAME`,
  which the existing rule "grant only what you hold" already confines to `SUPER_ADMIN`).
- No re-enable of a disabled key, no import or export of private keys, no other algorithm.
- No change of KEK in place: to move to a new KEK, rotate each key under it.
