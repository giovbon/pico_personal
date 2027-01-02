# System backup and recovery

## Current scope

Each system backup is a ZIP containing the following data.

- A standalone SQLite snapshot produced with `VACUUM INTO`, so committed WAL content is included in a consistent database image.
- Every attachment blob referenced by the attachment records in that database snapshot.
- A manifest with the format version, schema version, creation time, byte counts and SHA-256 checksums for each included file.

The database is copied as a whole. This preserves interaction history, memories, documents, tasks, policies, audit records, approval state and encrypted credential values, not only the Markdown content that appears in a document export.

Attachment files are copied in their stored representation. Sensitive and secret attachment blobs therefore remain encrypted exactly as stored. Sensitive/secret database payloads remain encrypted in the SQLite snapshot. Normal-classified data is not additionally encrypted by the backup format; treat the ZIP as private personal data. The manifest hashes the exact stored bytes. Backup creation also compares normal attachment blobs with their SQLite size/SHA-256 metadata. For encrypted attachments, SQLite's size and SHA-256 refer to the plaintext, so the backup preserves and hashes the ciphertext without decrypting it; use the matching master key and read the restored attachment to verify successful decryption.

The archive deliberately does **not** contain the local master key, API bearer token, runtime configuration, Telegram bot configuration, PicoClaw configuration, logs or external MCP server data. Back up the master-key file separately and securely. Without the matching key, encrypted records and credential values in a restored database cannot be decrypted. Keep a secure copy of the key outside the backup archive.

## Owner console

Open **Sistema → Backups locais** in the authenticated console. All files stay on the API host. With a database named `personal.db`, the server uses a private `personal.db.backups/` directory beside the database. The directory must be separate from attachment storage. Keep a trusted copy off the device in case the disk fails.

1. Choose **Criar backup**, review the destination and confirm within two minutes. The server verifies the staged ZIP before publishing it as `backup-<id>.zip` with mode `0600`.
2. Select **Verificar** to check an existing archive. The result summarizes schema version, attachment count and uncompressed size. It does not test the master key.
3. Choose **Restaurar**, review the source and destination, then confirm. The server checks that the ZIP still matches the preview, verifies it and restores into a fresh `recovery-<id>/` under the same private directory. The running instance keeps using its original data. Follow [Reconnect the restored data](#reconnect-the-restored-data) to use that copy.

Backups include SQLite search preferences. The master key stays outside every archive. **Keep a separate, secure copy of the matching key.** Anyone with the ZIP can read normal data.

The console only lists private regular files matching the managed naming convention. It accepts no uploads, downloads or custom destinations. Creation, verification and recovery run one at a time per API process with a four-minute request context. Allow space for temporary snapshots, a private copy of the ZIP during recovery and the restored data. Use the CLI for longer operations and trusted archives stored elsewhere.

## Create a backup

Stop is not required for normal application writes: SQLite creates a consistent database snapshot, then the backup copies the attachment blobs referenced by that snapshot. If an attachment disappears while its blob is being copied, the operation fails instead of publishing a partial archive.

Create a backup with the configured database and attachment locations:

```sh
go run ./cmd/pico-personal backup create \
  --output "$HOME/Backups/pico-personal-$(date +%F-%H%M%S).zip"
```

Override either storage location when needed:

```sh
go run ./cmd/pico-personal backup create \
  --db /path/to/personal.db \
  --attachments /path/to/attachments \
  --output /path/to/backups/personal.zip
```

The output file is created with owner-only permissions (`0600`). A new output directory is created with owner-only permissions (`0700`). Existing output files are never overwritten. The output cannot be placed inside the attachment storage directory.

The backup command requires an initialized, file-backed database. It does not run migrations or modify application records. An in-memory database is not eligible for system backup.

## Verify a backup

Run the read-only verification command after creating or copying a backup:

```sh
go run ./cmd/pico-personal backup verify --input "$HOME/Backups/pico-personal-YYYY-MM-DD-HHMMSS.zip"
```

Verification checks the ZIP structure, rejects duplicate/unlisted/unsafe paths, validates the versioned manifest and every declared size/SHA-256 checksum, and confirms the SQLite snapshot with `PRAGMA quick_check` and `PRAGMA foreign_key_check`. It also compares the SQLite attachment inventory with the exact set of blobs in the archive. It does not need the master key because it verifies stored bytes without attempting to decrypt them; it cannot prove that a missing or incorrect master key can decrypt the encrypted records.

The command is read-only with respect to the archive and application data. It temporarily extracts only the SQLite file into a private directory for database checks; attachment blobs are streamed through the checksum calculation and are not extracted. The manifest is not digitally signed: SHA-256 checks detect accidental corruption and mismatch with the manifest, but do not prove who created the archive or prevent an attacker from rebuilding both the contents and manifest. Keep backups in trusted storage.

## Restore to a new directory

Restore the verified system archive into a new application data directory:

```sh
go run ./cmd/pico-personal backup restore \
  --input "$HOME/Backups/pico-personal-YYYY-MM-DD-HHMMSS.zip" \
  --directory "$HOME/Restored/pico-personal"
```

The destination must not already exist. The command verifies the archive before creating restore files, extracts into a private temporary directory next to the destination, checks every extracted file against its SHA-256 and size, then checks the restored SQLite database and exact attachment inventory again. Only after those checks does it create the new destination and publish `personal.db` and `attachments/`. Existing databases and attachment directories are never replaced. On failure, temporary files and a newly reserved destination are removed.

The restored directory contains:

- `personal.db` — complete SQLite database snapshot.
- `attachments/` — all attachment blobs, retaining their original encrypted or plaintext storage representation.

The restore directory and attachment directory use mode `0700`; the database and attachment blobs use mode `0600`. Restore does not run migrations, start the API or change the current PicoPersonal installation.

### Reconnect the restored data

The archive does **not** include the master key. Before reading sensitive/secret records or encrypted credentials, restore the exact matching master-key file separately from your secure key backup. Do not generate a new key in its place.

To start the API using the restored database and attachments:

```sh
PICO_PERSONAL_DB="$HOME/Restored/pico-personal/personal.db" \
PICO_PERSONAL_ATTACHMENTS="$HOME/Restored/pico-personal/attachments" \
PICO_PERSONAL_KEY_FILE="$HOME/.config/pico-personal/master.key" \
go run ./cmd/pico-personal api serve
```

Replace the key-file path with the location of the separately restored matching key. The API bearer token is not included in the archive; the API can generate a new local token if its configured token file is absent.

A successful restore confirms archive integrity and database/blob consistency. It does not confirm that the separately stored master key is the correct key; verify that key securely before relying on encrypted records.
