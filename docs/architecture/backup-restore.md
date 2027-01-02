# System backup and recovery

## Current scope

The first backup command creates one ZIP containing:

- A standalone SQLite snapshot produced with `VACUUM INTO`, so committed WAL content is included in a consistent database image.
- Every attachment blob referenced by the attachment records in that database snapshot.
- A manifest with the format version, schema version, creation time, byte counts and SHA-256 checksums for each included file.

The database is copied as a whole. This preserves interaction history, memories, documents, tasks, policies, audit records, approval state and encrypted credential values, not only the Markdown content that appears in a document export.

Attachment files are copied in their stored representation. Sensitive and secret attachment blobs therefore remain encrypted exactly as stored. Sensitive/secret database payloads remain encrypted in the SQLite snapshot. Normal-classified data is not additionally encrypted by the backup format; treat the ZIP as private personal data.

The archive deliberately does **not** contain the local master key, API bearer token, runtime configuration, Telegram bot configuration, PicoClaw configuration, logs or external MCP server data. Back up the master-key file separately and securely. Without the matching key, encrypted records and credential values in a restored database cannot be decrypted. Keep a secure copy of the key outside the backup archive.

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

The command is read-only with respect to the archive and application data. It temporarily extracts only the SQLite file into a private directory for database checks; attachment blobs are streamed through the checksum calculation and are not extracted.

## Restore status

Restore is not implemented yet. The next increment will restore only into a new, empty destination after full pre-validation, and will never overwrite an existing database or attachment directory.
